//! Companion authentication middleware.
//!
//! Protected HTTP and WebSocket requests use origin-bound ECDSA P-256 signatures
//! and bind the exact request-body bytes. Viewer resource URLs use one-use tickets.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::to_bytes;
use axum::extract::State;
use axum::http::Uri;
use axum::http::{header, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::Deserialize;

use sha2::{Digest, Sha256};
use url::Url;

use super::errors::ApiError;
use super::pairing::PairingState;

/// Name of the header carrying the timestamp used in the signature.
const TIMESTAMP_HEADER: &str = "x-companion-timestamp";

/// Maximum clock skew allowed (seconds).
const MAX_TIMESTAMP_SKEW: u64 = 30;
const KEY_HEADER: &str = "x-companion-key";
const SIGNATURE_HEADER: &str = "x-companion-signature";
const NONCE_HEADER: &str = "x-companion-nonce";
const BODY_HASH_HEADER: &str = "x-companion-body-sha256";
const MAX_REQUEST_BODY_BYTES: usize = 10 * 1024 * 1024;
pub(super) const AUTH_PROTOCOL_VERSION: u32 = 3;
pub(super) const AUTH_SIGNATURE_MISMATCH_CODE: &str = "companion_auth_signature_mismatch";
pub(super) const PAIRING_NOT_FOUND_CODE: &str = "companion_pairing_not_found";

/// In-memory state for short-lived viewer URL tickets.
pub struct AuthState {
    pub viewer_tickets: Arc<ViewerTicketStore>,
}

impl AuthState {
    pub fn new() -> Self {
        Self {
            viewer_tickets: Arc::new(ViewerTicketStore::default()),
        }
    }
}

const VIEWER_TICKET_TTL_SECONDS: u64 = 30;
const MAX_OUTSTANDING_VIEWER_TICKETS: usize = 4096;

#[derive(Clone)]
struct ViewerTicketScope {
    origin: String,
    method: String,
    target: String,
    body_hash: String,
    expires_at: u64,
}

#[derive(Default)]
pub struct ViewerTicketStore {
    tickets: Mutex<HashMap<String, ViewerTicketScope>>,
}

#[derive(Clone)]
pub struct ViewerAuthState {
    pub pairing: Arc<PairingState>,
    pub tickets: Arc<ViewerTicketStore>,
}

impl ViewerTicketStore {
    pub fn issue(&self, origin: &str, method: &str, path_and_query: &str) -> Result<String, ApiError> {
        let origin = require_normalized_browser_origin(origin)?;
        if method != "GET" {
            return Err(ApiError::Forbidden("Viewer tickets only support GET".to_string()));
        }
        let uri: Uri = path_and_query
            .parse()
            .map_err(|_| ApiError::Forbidden("Invalid viewer ticket target".to_string()))?;
        if !is_viewer_target(&uri) {
            return Err(ApiError::Forbidden("Invalid viewer ticket target".to_string()));
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let expires_at = now.saturating_add(VIEWER_TICKET_TTL_SECONDS);
        let ticket = uuid::Uuid::new_v4().simple().to_string();
        let scope = ViewerTicketScope {
            origin,
            method: method.to_string(),
            target: canonical_target(&uri, true),
            body_hash: base64::engine::general_purpose::STANDARD.encode(Sha256::digest([])),
            expires_at,
        };
        let mut tickets = self
            .tickets
            .lock()
            .map_err(|_| ApiError::Internal("Viewer ticket storage is unavailable".to_string()))?;
        tickets.retain(|_, existing| existing.expires_at > now);
        if tickets.len() >= MAX_OUTSTANDING_VIEWER_TICKETS {
            return Err(ApiError::Forbidden("Viewer ticket capacity is temporarily exhausted".to_string()));
        }
        tickets.insert(ticket.clone(), scope);
        Ok(ticket)
    }

    fn consume(&self, ticket: &str, method: &str, uri: &Uri, origin: Option<&str>) -> bool {
        let Ok(mut tickets) = self.tickets.lock() else { return false };
        let Some(scope) = tickets.get(ticket).cloned() else { return false };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let origin_matches = match origin {
            None => true,
            Some(presented) => normalize_browser_origin(presented).as_deref() == Some(scope.origin.as_str()),
        };
        let scope_matches = scope.expires_at > now
            && origin_matches
            && scope.method == method
            && scope.body_hash == base64::engine::general_purpose::STANDARD.encode(Sha256::digest([]))
            && scope.target == canonical_target(uri, false);
        if !scope_matches {
            if scope.expires_at <= now {
                tickets.remove(ticket);
            }
            return false;
        }
        tickets.remove(ticket).is_some()
    }
}

fn is_viewer_target(uri: &Uri) -> bool {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return false;
    }
    let segments: Vec<&str> = uri.path().split('/').collect();
    let viewer_route = match segments.as_slice() {
        ["", "api", "viewer", drive, endpoint] if !drive.is_empty() => matches!(*endpoint, "file" | "download"),
        ["", "api", "viewer", drive, "archive", "v2", "member"] if !drive.is_empty() => true,
        _ => false,
    };
    if !viewer_route {
        return false;
    }
    url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()).all(|(key, _)| {
        !matches!(
            key.as_ref(),
            "ticket" | "hmac" | "ts" | "origin" | "sig" | "nonce" | "key" | "body_sha256"
        )
    })
}

fn canonical_target(uri: &Uri, issuance: bool) -> String {
    let mut parameters: Vec<(String, String)> = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .filter(|(key, _)| issuance || key != "ticket")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    parameters.sort();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters.iter().map(|(key, value)| (key, value)))
        .finish();
    if query.is_empty() {
        uri.path().to_string()
    } else {
        format!("{}?{query}", uri.path())
    }
}

struct SignedRequestCredentials {
    origin: String,
    public_key: String,
    signature: String,
    timestamp: String,
    nonce: String,
    body_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WsAuthFrame {
    action: String,
    key: String,
    signature: String,
    timestamp: String,
    nonce: String,
    body_sha256: String,
}

/// Parse and normalize a browser origin to its exact serialized form.
pub fn normalize_browser_origin(origin: &str) -> Option<String> {
    let Ok(url) = Url::parse(origin) else {
        return None;
    };

    match url.scheme() {
        "http" | "https" => Some(url.origin().ascii_serialization()),
        _ => None,
    }
}

/// Return true for local development origins served from loopback hosts.
pub fn is_loopback_dev_origin(origin: &str) -> bool {
    let Some(normalized_origin) = normalize_browser_origin(origin) else {
        return false;
    };

    let Ok(url) = Url::parse(&normalized_origin) else {
        return false;
    };

    let Some(host) = url.host_str() else {
        return false;
    };

    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// Return true when the origin is a valid browser origin that may access the localhost API via CORS.
pub fn is_allowed_browser_origin_for_cors(origin: &str) -> bool {
    if is_loopback_dev_origin(origin) {
        return true;
    }

    normalize_browser_origin(origin).is_some()
}

/// Parse and normalize a browser origin or reject it as invalid.
pub fn require_normalized_browser_origin(origin: &str) -> Result<String, ApiError> {
    normalize_browser_origin(origin)
        .ok_or_else(|| ApiError::Forbidden("Origin is not allowed to access the companion bootstrap API".to_string()))
}

pub(super) fn validate_websocket_origin(origin: Option<&str>) -> Result<String, ApiError> {
    let raw_origin = origin.ok_or_else(|| ApiError::Forbidden("Missing or invalid Origin header".to_string()))?;
    normalize_browser_origin(raw_origin)
        .filter(|normalized| normalized == raw_origin)
        .ok_or_else(|| ApiError::Forbidden("Missing or invalid Origin header".to_string()))
}

pub(super) fn validate_websocket_upgrade_target(uri: &Uri) -> Result<(), ApiError> {
    if uri.path() != "/api/ws" || uri.query().is_some() {
        return Err(ApiError::Forbidden("WebSocket URL must not contain query credentials".to_string()));
    }
    Ok(())
}

fn signature_payload(origin: &str, timestamp: &str, nonce: &str, method: &str, uri: &Uri, body_hash: &str) -> String {
    let mut parameters: Vec<(String, String)> = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .filter(|(key, _)| !matches!(key.as_ref(), "sig" | "ts" | "nonce" | "key" | "body_sha256" | "origin" | "hmac"))
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    parameters.sort();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters.iter().map(|(key, value)| (key, value)))
        .finish();
    let target = if query.is_empty() {
        uri.path().to_string()
    } else {
        format!("{}?{query}", uri.path())
    };
    format!("{origin}\n{timestamp}\n{nonce}\n{method}\n{target}\n{body_hash}")
}

/// Axum middleware that authenticates a request with the origin's registered P-256 key.
/// The body is buffered and restored so the digest covers the exact bytes delivered to the handler.
pub async fn require_auth(State(pairing): State<Arc<PairingState>>, request: Request<axum::body::Body>, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return ApiError::Forbidden("Request body is too large or unreadable".to_string()).into_response(),
    };
    let actual_body_hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes));
    let request = Request::from_parts(parts, axum::body::Body::from(bytes));
    let result = extract_signed_credentials(&request).and_then(|credentials| {
        validate_signed_request(&pairing, credentials, request.uri(), request.method().as_str(), &actual_body_hash)
    });
    match result {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    }
}

fn extract_signed_credentials(request: &Request<axum::body::Body>) -> Result<SignedRequestCredentials, ApiError> {
    let raw_origin = request
        .headers()
        .get("origin")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::Forbidden("Missing or invalid Origin header".to_string()))?;
    let origin = normalize_browser_origin(raw_origin)
        .filter(|normalized| normalized == raw_origin)
        .ok_or_else(|| ApiError::Forbidden("Missing or invalid Origin header".to_string()))?;
    let header = |name: &str, message: &str| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| ApiError::Forbidden(message.to_string()))
    };
    Ok(SignedRequestCredentials {
        origin,
        public_key: header(KEY_HEADER, "Missing X-Companion-Key header")?,
        signature: header(SIGNATURE_HEADER, "Missing X-Companion-Signature header")?,
        timestamp: header(TIMESTAMP_HEADER, "Missing X-Companion-Timestamp header")?,
        nonce: header(NONCE_HEADER, "Missing X-Companion-Nonce header")?,
        body_hash: header(BODY_HASH_HEADER, "Missing X-Companion-Body-SHA256 header")?,
    })
}

fn validate_signed_request(
    pairing: &PairingState,
    credentials: SignedRequestCredentials,
    uri: &Uri,
    method: &str,
    actual_body_hash: &str,
) -> Result<(), ApiError> {
    let SignedRequestCredentials {
        origin,
        public_key,
        signature,
        timestamp,
        nonce,
        body_hash,
    } = credentials;
    let origin = require_normalized_browser_origin(&origin)?;
    if !pairing.is_origin_paired(&origin) {
        return Err(ApiError::forbidden_code("Not paired with this origin", PAIRING_NOT_FOUND_CODE));
    }
    let registered_key = pairing
        .get_public_key_for_origin(&origin)
        .ok_or_else(|| ApiError::forbidden_code("Not paired with this origin", PAIRING_NOT_FOUND_CODE))?;
    if public_key != registered_key {
        return Err(ApiError::forbidden_code("Invalid authentication", AUTH_SIGNATURE_MISMATCH_CODE));
    }
    if body_hash != actual_body_hash {
        return Err(ApiError::Forbidden("Request body hash mismatch".to_string()));
    }
    let timestamp_value: u64 = timestamp
        .parse()
        .map_err(|_| ApiError::Forbidden("Invalid timestamp format".to_string()))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    if now.abs_diff(timestamp_value) > MAX_TIMESTAMP_SKEW {
        return Err(ApiError::Forbidden("Request timestamp too old or too new".to_string()));
    }
    let nonce_bytes = base64::engine::general_purpose::STANDARD
        .decode(&nonce)
        .map_err(|_| ApiError::Forbidden("Invalid nonce".to_string()))?;
    if nonce_bytes.len() != 16 {
        return Err(ApiError::Forbidden("Invalid nonce".to_string()));
    }
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(&public_key)
        .map_err(|_| ApiError::Forbidden("Invalid public key".to_string()))?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&key_bytes).map_err(|_| ApiError::Forbidden("Invalid public key".to_string()))?;
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .map_err(|_| ApiError::Forbidden("Invalid signature".to_string()))?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| ApiError::Forbidden("Invalid signature".to_string()))?;
    let payload = signature_payload(&origin, &timestamp, &nonce, method, uri, &body_hash);
    verifying_key
        .verify(payload.as_bytes(), &signature)
        .map_err(|_| ApiError::forbidden_code("Invalid authentication", AUTH_SIGNATURE_MISMATCH_CODE))?;

    // Only valid signatures consume nonces. The operation is atomic to reject concurrent replays.
    if !pairing.consume_request_nonce(&format!("{origin}\n{nonce}")) {
        return Err(ApiError::Forbidden(
            "Request nonce has already been used or replay cache is full".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn validate_websocket_auth_frame(pairing: &PairingState, origin: &str, text: &str) -> Result<(), ApiError> {
    let origin = validate_websocket_origin(Some(origin))?;
    let frame: WsAuthFrame =
        serde_json::from_str(text).map_err(|_| ApiError::Forbidden("Invalid WebSocket authentication frame".to_string()))?;
    if frame.action != "authenticate" {
        return Err(ApiError::Forbidden(
            "WebSocket authentication must be the first message".to_string(),
        ));
    }
    let empty_body_hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest([]));
    if frame.body_sha256 != empty_body_hash {
        return Err(ApiError::Forbidden("Invalid WebSocket authentication body hash".to_string()));
    }
    let uri: Uri = "/api/ws".parse().expect("static WebSocket route is valid");
    validate_signed_request(
        pairing,
        SignedRequestCredentials {
            origin,
            public_key: frame.key,
            signature: frame.signature,
            timestamp: frame.timestamp,
            nonce: frame.nonce,
            body_hash: frame.body_sha256,
        },
        &uri,
        "GET",
        &empty_body_hash,
    )
}

pub(super) async fn validate_ws_first_frame<F, Fut>(pairing: &PairingState, origin: &str, read_first_frame: F, timeout: Duration) -> bool
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Option<String>>,
{
    match tokio::time::timeout(timeout, read_first_frame()).await {
        Ok(Some(frame)) => validate_websocket_auth_frame(pairing, origin, &frame).is_ok(),
        _ => false,
    }
}

/// Authenticate viewer resources with ECDSA headers or a one-use viewer ticket.
/// The ticket value is never included in an authentication error or log message.
pub async fn require_viewer_auth(State(state): State<ViewerAuthState>, request: Request<axum::body::Body>, next: Next) -> Response {
    let ticket_values: Vec<String> = url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .filter(|(key, _)| key == "ticket")
        .map(|(_, value)| value.into_owned())
        .collect();
    if !ticket_values.is_empty() {
        let (parts, body) = request.into_parts();
        let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return add_viewer_security_headers(
                    ApiError::Forbidden("Request body is too large or unreadable".to_string()).into_response(),
                );
            }
        };
        let empty_body = bytes.is_empty();
        let request = Request::from_parts(parts, axum::body::Body::from(bytes));
        let valid = ticket_values.len() == 1
            && !ticket_values[0].is_empty()
            && empty_body
            && state.tickets.consume(
                &ticket_values[0],
                request.method().as_str(),
                request.uri(),
                request.headers().get(header::ORIGIN).and_then(|value| value.to_str().ok()),
            );
        return add_viewer_security_headers(if valid {
            next.run(request).await
        } else {
            ApiError::Forbidden("Invalid or expired viewer ticket".to_string()).into_response()
        });
    }

    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return add_viewer_security_headers(ApiError::Forbidden("Request body is too large or unreadable".to_string()).into_response())
        }
    };
    let actual_body_hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes));
    let request = Request::from_parts(parts, axum::body::Body::from(bytes));
    let result = extract_signed_credentials(&request).and_then(|credentials| {
        validate_signed_request(
            &state.pairing,
            credentials,
            request.uri(),
            request.method().as_str(),
            &actual_body_hash,
        )
    });
    add_viewer_security_headers(match result {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    })
}

fn add_viewer_security_headers(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert("referrer-policy", axum::http::HeaderValue::from_static("no-referrer"));
    response
}

pub async fn viewer_ticket_response_headers(request: Request<axum::body::Body>, next: Next) -> Response {
    add_viewer_security_headers(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::{
        is_allowed_browser_origin_for_cors, is_loopback_dev_origin, normalize_browser_origin, require_auth, require_viewer_auth,
        signature_payload, validate_websocket_auth_frame, validate_websocket_origin, validate_websocket_upgrade_target,
        validate_ws_first_frame, viewer_ticket_response_headers, ViewerAuthState, ViewerTicketStore, AUTH_PROTOCOL_VERSION,
    };
    use crate::server::handlers::create_viewer_ticket;
    use crate::server::pairing::PairingState;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::{any, get, post};
    use axum::Router;
    use base64::Engine;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    fn paired_ws_key(origin: &str) -> (Arc<PairingState>, SigningKey) {
        // Use a deterministic key for test reproducibility; this is test-only code.
        let signing_key = SigningKey::from_bytes((&[17u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let pairing = Arc::new(PairingState::new_with_memory_keychain());
        let (pairing_id, _, _) = pairing
            .initiate_with_public_key(
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                &public_key,
                origin,
            )
            .unwrap();
        pairing.companion_confirm(&pairing_id).unwrap();
        pairing.confirm_public_key(&pairing_id, origin, &public_key).unwrap();
        (pairing, signing_key)
    }

    fn signed_ws_auth_frame(signing_key: &SigningKey, origin: &str, nonce_value: u8) -> String {
        // Use a deterministic timestamp and nonce_value for test vector reproducibility; this is test-only code.
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs().to_string();
        let nonce = base64::engine::general_purpose::STANDARD.encode([nonce_value; 16]);
        let body_sha256 = base64::engine::general_purpose::STANDARD.encode(Sha256::digest([]));
        let uri: axum::http::Uri = "/api/ws".parse().unwrap();
        let payload = signature_payload(origin, &timestamp, &nonce, "GET", &uri, &body_sha256);
        let signature: Signature = signing_key.sign(payload.as_bytes());
        serde_json::json!({
            "action": "authenticate",
            "key": base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes()),
            "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            "timestamp": timestamp,
            "nonce": nonce,
            "body_sha256": body_sha256,
        })
        .to_string()
    }

    #[tokio::test]
    async fn authenticated_requests_reject_bodies_over_the_existing_10_mib_limit() {
        assert_eq!(super::MAX_REQUEST_BODY_BYTES, 10 * 1024 * 1024);
        let app = Router::new()
            .route("/api/upload", post(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(PairingState::new_with_memory_keychain()),
                require_auth,
            ));
        let oversized = vec![0u8; super::MAX_REQUEST_BODY_BYTES + 1];
        let response = app
            .oneshot(Request::post("/api/upload").body(Body::from(oversized)).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Request body is too large or unreadable"));
    }

    #[test]
    fn websocket_auth_uses_protocol_v3_and_rejects_bad_origin_frame_and_replay() {
        let origin = "http://localhost:3000";
        let (pairing, signing_key) = paired_ws_key(origin);
        assert_eq!(AUTH_PROTOCOL_VERSION, 3);
        assert_eq!(validate_websocket_origin(Some(origin)).unwrap(), origin);
        assert!(validate_websocket_origin(None).is_err());
        assert!(validate_websocket_origin(Some("http://localhost:3000/")).is_err());
        assert!(validate_websocket_upgrade_target(&"/api/ws".parse().unwrap()).is_ok());
        assert!(validate_websocket_upgrade_target(&"/api/ws?hmac=legacy".parse().unwrap()).is_err());
        assert!(validate_websocket_upgrade_target(&"/api/ws?signature=credential".parse().unwrap()).is_err());

        let valid = signed_ws_auth_frame(&signing_key, origin, 1);
        assert!(validate_websocket_auth_frame(&pairing, origin, &valid).is_ok());
        assert!(
            validate_websocket_auth_frame(&pairing, origin, &valid).is_err(),
            "nonce replay must fail"
        );
        assert!(validate_websocket_auth_frame(&pairing, "https://other.example", &signed_ws_auth_frame(&signing_key, origin, 2)).is_err());
        assert!(validate_websocket_auth_frame(&pairing, origin, "not-json").is_err());

        let mut bad_signature = serde_json::from_str::<serde_json::Value>(&signed_ws_auth_frame(&signing_key, origin, 6)).unwrap();
        bad_signature["signature"] = serde_json::json!("not-a-valid-signature");
        assert!(validate_websocket_auth_frame(&pairing, origin, &bad_signature.to_string()).is_err());

        let mut control = serde_json::from_str::<serde_json::Value>(&signed_ws_auth_frame(&signing_key, origin, 3)).unwrap();
        control["action"] = serde_json::json!("subscribe");
        assert!(validate_websocket_auth_frame(&pairing, origin, &control.to_string()).is_err());

        let mut invalid_body_hash = serde_json::from_str::<serde_json::Value>(&signed_ws_auth_frame(&signing_key, origin, 4)).unwrap();
        invalid_body_hash["body_sha256"] = serde_json::json!("not-the-empty-body-hash");
        assert!(validate_websocket_auth_frame(&pairing, origin, &invalid_body_hash.to_string()).is_err());
    }

    #[tokio::test]
    async fn websocket_first_frame_must_arrive_before_timeout_and_validate_successfully() {
        let origin = "http://localhost:3000";
        let (pairing, signing_key) = paired_ws_key(origin);
        let valid = signed_ws_auth_frame(&signing_key, origin, 5);
        assert!(validate_ws_first_frame(&pairing, origin, || async { Some(valid) }, Duration::from_secs(1)).await);
        assert!(!validate_ws_first_frame(&pairing, origin, || async { None }, Duration::from_secs(1)).await);
        assert!(
            !validate_ws_first_frame(
                &pairing,
                origin,
                || async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Some("late".to_string())
                },
                Duration::from_millis(1),
            )
            .await
        );
    }

    #[test]
    fn server_signature_contract_binds_exact_received_json_bytes() {
        use base64::Engine;
        use sha2::Digest;

        let origin = "http://localhost:3000";
        let timestamp = "1700000000";
        let nonce = "AAECAwQFBgcICQoLDA0ODw==";
        let method = "POST";
        let uri: axum::http::Uri = "/api/download-intents".parse().unwrap();
        let body = br#"{"drive":"test","path":"files.zip","member_path":"inner/report.txt"}"#;
        let body_hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body));
        let expected = format!("{origin}\n{timestamp}\n{nonce}\n{method}\n/api/download-intents\n{body_hash}");

        let actual = signature_payload(origin, timestamp, nonce, method, &uri, &body_hash);
        assert_eq!(actual, expected);
    }

    #[test]
    fn ecdsa_authenticates_the_exact_http_body_and_rejects_replay_without_burning_nonce_on_tamper() {
        use axum::body::{Body, Bytes};
        use axum::http::{Request, StatusCode, Uri};
        use axum::routing::post;
        use axum::Router;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use sha2::Digest;
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};
        use tower::ServiceExt;

        let origin = "http://localhost:3000";
        let signing_key = SigningKey::from_bytes((&[1u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let pairing = Arc::new(PairingState::new_with_memory_keychain());
        let nonce_browser = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let (pairing_id, _, _) = pairing.initiate_with_public_key(nonce_browser, &public_key, origin).unwrap();
        pairing.companion_confirm(&pairing_id).unwrap();
        pairing.confirm_public_key(&pairing_id, origin, &public_key).unwrap();

        let body = r#"{"drive":"test","path":"files.zip","member_path":"inner/report.txt"}"#;
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs().to_string();
        let nonce = base64::engine::general_purpose::STANDARD.encode([0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let body_hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()));
        let uri: Uri = "/api/download-intents".parse().unwrap();
        let payload = signature_payload(origin, &timestamp, &nonce, "POST", &uri, &body_hash);
        let signature: Signature = signing_key.sign(payload.as_bytes());
        let signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let expected_body = Bytes::from(body.to_owned());
        let app = Router::new()
            .route(
                "/api/download-intents",
                post(move |received: Bytes| {
                    let expected_body = expected_body.clone();
                    async move {
                        if received == expected_body {
                            StatusCode::OK
                        } else {
                            StatusCode::BAD_REQUEST
                        }
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(Arc::clone(&pairing), require_auth));

        let mut invalid_signature_bytes = base64::engine::general_purpose::STANDARD.decode(&signature).unwrap();
        invalid_signature_bytes[0] ^= 0x01;
        let invalid_signature = base64::engine::general_purpose::STANDARD.encode(invalid_signature_bytes);
        let make_request = |request_body: &str, request_signature: &str, request_origin: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/download-intents")
                .header("origin", request_origin)
                .header("x-companion-key", public_key.as_str())
                .header("x-companion-signature", request_signature)
                .header("x-companion-timestamp", timestamp.as_str())
                .header("x-companion-nonce", nonce.as_str())
                .header("x-companion-body-sha256", body_hash.as_str())
                .body(Body::from(request_body.to_owned()))
                .unwrap()
        };

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let tampered_body = app
                .clone()
                .oneshot(make_request(r#"{"drive":"other"}"#, &signature, origin))
                .await
                .unwrap();
            assert_eq!(tampered_body.status(), StatusCode::FORBIDDEN);

            let invalid_signature_response = app.clone().oneshot(make_request(body, &invalid_signature, origin)).await.unwrap();
            assert_eq!(invalid_signature_response.status(), StatusCode::FORBIDDEN);

            let wrong_origin = app
                .clone()
                .oneshot(make_request(body, &signature, "http://other.example"))
                .await
                .unwrap();
            assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);

            let valid = app.clone().oneshot(make_request(body, &signature, origin)).await.unwrap();
            assert_eq!(valid.status(), StatusCode::OK);

            let replay = app.oneshot(make_request(body, &signature, origin)).await.unwrap();
            assert_eq!(replay.status(), StatusCode::FORBIDDEN);
        });
    }

    #[tokio::test]
    async fn signed_ticket_issuance_route_returns_no_store_one_use_ticket() {
        let origin = "http://localhost:3000";
        let signing_key = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let pairing = Arc::new(PairingState::new_with_memory_keychain());
        let (pairing_id, _, _) = pairing
            .initiate_with_public_key(
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                &public_key,
                origin,
            )
            .unwrap();
        pairing.companion_confirm(&pairing_id).unwrap();
        pairing.confirm_public_key(&pairing_id, origin, &public_key).unwrap();
        let tickets = Arc::new(ViewerTicketStore::default());
        let issue_router = Router::new()
            .route("/api/viewer/tickets", post(create_viewer_ticket))
            .layer(axum::middleware::from_fn_with_state(Arc::clone(&pairing), require_auth))
            .layer(axum::middleware::from_fn(viewer_ticket_response_headers))
            .layer(axum::Extension(Arc::clone(&tickets)));
        let viewer_router = Router::new()
            .route("/api/viewer/{drive}/file", get(|| async { "viewer bytes" }))
            .layer(axum::middleware::from_fn_with_state(
                ViewerAuthState { pairing, tickets },
                require_viewer_auth,
            ));
        let app = Router::new().merge(issue_router).merge(viewer_router);

        let body = r#"{"method":"GET","path_and_query":"/api/viewer/root/file?path=folder%2Ffile.pdf"}"#;
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs().to_string();
        let nonce = base64::engine::general_purpose::STANDARD.encode([0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let body_hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()));
        let uri = "/api/viewer/tickets".parse().unwrap();
        let payload = signature_payload(origin, &timestamp, &nonce, "POST", &uri, &body_hash);
        let signature: Signature = signing_key.sign(payload.as_bytes());
        let signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        let rejected = app
            .clone()
            .oneshot(
                Request::post("/api/viewer/tickets")
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
        assert_eq!(rejected.headers()["cache-control"], "no-store");
        assert_eq!(rejected.headers()["referrer-policy"], "no-referrer");

        let issued = app
            .clone()
            .oneshot(
                Request::post("/api/viewer/tickets")
                    .header("origin", origin)
                    .header("content-type", "application/json")
                    .header("x-companion-key", &public_key)
                    .header("x-companion-signature", signature)
                    .header("x-companion-timestamp", timestamp)
                    .header("x-companion-nonce", nonce)
                    .header("x-companion-body-sha256", body_hash)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(issued.status(), StatusCode::OK);
        assert_eq!(issued.headers()["cache-control"], "no-store");
        assert_eq!(issued.headers()["referrer-policy"], "no-referrer");
        let response_bytes = axum::body::to_bytes(issued.into_body(), usize::MAX).await.unwrap();
        let ticket = serde_json::from_slice::<serde_json::Value>(&response_bytes).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string();

        let viewer_url = format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={ticket}");
        let redeemed = app
            .clone()
            .oneshot(Request::get(&viewer_url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(redeemed.status(), StatusCode::OK);
        assert_eq!(redeemed.headers()["cache-control"], "no-store");
        assert_eq!(redeemed.headers()["referrer-policy"], "no-referrer");
        let replay = app.oneshot(Request::get(viewer_url).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn viewer_ticket_issuance_rejects_non_get_and_non_viewer_targets() {
        let tickets = ViewerTicketStore::default();
        let origin = "http://localhost:3000";
        assert!(tickets.issue(origin, "POST", "/api/viewer/root/file?path=one.pdf").is_err());
        for target in [
            "/api/drives",
            "/api/viewer/root/other/file",
            "/api/viewer/tickets",
            "/api/viewer/root/file?path=one.pdf&ticket=old",
            "/api/viewer/root/file?path=one.pdf&hmac=old",
            "https://example.test/api/viewer/root/file?path=one.pdf",
        ] {
            assert!(tickets.issue(origin, "GET", target).is_err(), "accepted target {target}");
        }
    }

    #[tokio::test]
    async fn concurrent_viewer_ticket_redeemers_only_allow_one_handler() {
        let tickets = Arc::new(ViewerTicketStore::default());
        let origin = "http://localhost:3000";
        let ticket = tickets.issue(origin, "GET", "/api/viewer/root/file?path=one.pdf").unwrap();
        let router = Router::new()
            .route("/api/viewer/{drive}/file", get(|| async { "viewer bytes" }))
            .layer(axum::middleware::from_fn_with_state(
                ViewerAuthState {
                    pairing: Arc::new(PairingState::new_with_memory_keychain()),
                    tickets,
                },
                require_viewer_auth,
            ));
        let url = format!("/api/viewer/root/file?path=one.pdf&ticket={ticket}");
        let first = router.clone().oneshot(Request::get(&url).body(Body::empty()).unwrap());
        let second = router.oneshot(Request::get(&url).body(Body::empty()).unwrap());
        let (first, second) = tokio::join!(first, second);
        let statuses = [first.unwrap().status(), second.unwrap().status()];
        assert_eq!(statuses.iter().filter(|status| **status == StatusCode::OK).count(), 1);
        assert_eq!(statuses.iter().filter(|status| **status == StatusCode::FORBIDDEN).count(), 1);
    }

    #[tokio::test]
    async fn viewer_route_requires_one_use_ticket_scoped_to_origin_method_and_exact_target() {
        let origin = "http://localhost:3000";
        let tickets = Arc::new(ViewerTicketStore::default());
        let state = ViewerAuthState {
            pairing: Arc::new(PairingState::new_with_memory_keychain()),
            tickets: Arc::clone(&tickets),
        };
        let router = Router::new()
            .route("/api/viewer/{drive}/file", any(|| async { "viewer bytes" }))
            .layer(axum::middleware::from_fn_with_state(state, require_viewer_auth));

        let legacy = router
            .clone()
            .oneshot(
                Request::get("/api/viewer/root/file?path=folder%2Ffile.pdf&hmac=reusable&ts=123&origin=http%3A%2F%2Flocalhost%3A3000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::FORBIDDEN);
        assert_eq!(legacy.headers()["cache-control"], "no-store");
        assert_eq!(legacy.headers()["referrer-policy"], "no-referrer");

        let ticket = tickets
            .issue(origin, "GET", "/api/viewer/root/file?path=folder%2Ffile.pdf")
            .unwrap();
        let mismatch = router
            .clone()
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=other.pdf&ticket={ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);

        let correct_after_scope_mismatch = router
            .clone()
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            correct_after_scope_mismatch.status(),
            StatusCode::OK,
            "a wrong-scope redemption must not consume the ticket"
        );

        let wrong_method_ticket = tickets
            .issue(origin, "GET", "/api/viewer/root/file?path=folder%2Ffile.pdf")
            .unwrap();
        let wrong_method = router
            .clone()
            .oneshot(
                Request::post(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={wrong_method_ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_method.status(), StatusCode::FORBIDDEN);

        let body_ticket = tickets
            .issue(origin, "GET", "/api/viewer/root/file?path=folder%2Ffile.pdf")
            .unwrap();
        let nonempty_body = router
            .clone()
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={body_ticket}"))
                    .body(Body::from("unexpected body"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nonempty_body.status(), StatusCode::FORBIDDEN);

        let expired_ticket = tickets
            .issue(origin, "GET", "/api/viewer/root/file?path=folder%2Ffile.pdf")
            .unwrap();
        {
            let mut stored = tickets.tickets.lock().unwrap();
            stored.get_mut(&expired_ticket).unwrap().expires_at = 0;
        }
        let expired = router
            .clone()
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={expired_ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::FORBIDDEN);

        let ticket = tickets
            .issue(origin, "GET", "/api/viewer/root/file?path=folder%2Ffile.pdf")
            .unwrap();
        let wrong_origin = router
            .clone()
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={ticket}"))
                    .header("origin", "https://different.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);

        let ticket = tickets
            .issue(origin, "GET", "/api/viewer/root/file?path=folder%2Ffile.pdf")
            .unwrap();
        let successful = router
            .clone()
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(successful.status(), StatusCode::OK);
        assert_eq!(successful.headers()["cache-control"], "no-store");
        assert_eq!(successful.headers()["referrer-policy"], "no-referrer");

        let replay = router
            .oneshot(
                Request::get(format!("/api/viewer/root/file?path=folder%2Ffile.pdf&ticket={ticket}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn normalizes_browser_origins_exactly() {
        assert_eq!(
            normalize_browser_origin("https://Sambee.Example.com:8443").as_deref(),
            Some("https://sambee.example.com:8443")
        );
        assert_eq!(
            normalize_browser_origin("http://localhost:5173").as_deref(),
            Some("http://localhost:5173")
        );
    }

    #[test]
    fn recognizes_typical_loopback_dev_origins() {
        assert!(is_loopback_dev_origin("http://localhost:5173"));
        assert!(is_loopback_dev_origin("http://127.0.0.1:3000"));
        assert!(is_loopback_dev_origin("https://localhost:8443"));
        assert!(!is_loopback_dev_origin("https://sambee.example.com"));
    }

    #[test]
    fn cors_allows_valid_browser_origins_and_rejects_non_http_origins() {
        assert!(is_allowed_browser_origin_for_cors("https://sambee.example.com"));
        assert!(is_allowed_browser_origin_for_cors("http://127.0.0.1:5173"));
        assert!(!is_allowed_browser_origin_for_cors("file:///tmp/index.html"));
        assert!(!is_allowed_browser_origin_for_cors("not-an-origin"));
    }
}
