//! Pairing protocol — Bluetooth-style numeric comparison.
//!
//! Registers an origin-bound browser public key through a one-time
//! user-confirmed exchange. The public key is stored in the OS keychain and
//! used to authenticate subsequent API requests.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use log::{info, warn};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::DownloadIntent;

#[cfg(test)]
#[derive(Clone, Copy)]
pub enum VerifiedOriginRecordReason {
    PairingCompleted,
}

/// Keyring service name for pairing credentials.
const KEYRING_SERVICE: &str = "sambee-companion";

/// Reserved keyring account used to persist the list of paired origins.
const KEYRING_PAIRED_ORIGINS_ACCOUNT: &str = "__paired_origins__";
const KEYRING_SETTINGS_AUTHORITY_ACCOUNT: &str = "__settings_authority__";
pub const SETTINGS_STATUS_CHANGED_EVENT: &str = "settings-status-changed";

/// Select the most recently paired remaining origin, excluding removed.
fn fallback_authority<'a>(paired_origins: &'a [String], removed: Option<&str>) -> Option<&'a str> {
    paired_origins
        .iter()
        .rev()
        .find(|origin| removed.is_none_or(|removed| origin.as_str() != removed))
        .map(String::as_str)
}

#[derive(Default)]
pub struct SettingsAuthority {
    pub origin: Option<String>,
    pub generation: u64,
}

/// Maximum age of a pending pairing before it expires.
const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);

/// Short global cooldown between pairing-window creations.
const PAIRING_WINDOW_COOLDOWN: Duration = Duration::from_secs(5);

/// Allow only one pending pairing at a time so arbitrary sites cannot fan out
/// native approval windows concurrently.
const MAX_PENDING_PAIRINGS: usize = 1;
const REQUEST_NONCE_CACHE_TTL: Duration = Duration::from_secs(61);
const MAX_REQUEST_NONCES: usize = 8192;

#[derive(Debug, thiserror::Error)]
pub enum PairingInitiateError {
    #[error("{0}")]
    Validation(String),

    #[error("{0}")]
    RateLimited(String),
}

/// Tracks in-flight pairing attempts and completed pairings.
#[allow(dead_code)]
pub struct PairingState {
    /// Pending pairings awaiting confirmation.
    pending: Mutex<HashMap<String, PendingPairing>>,
    /// Timestamp of the last pairing-window creation.
    last_initiated_at: Mutex<Option<Instant>>,
    /// Serializes paired-origin and settings-authority updates.
    origin_updates: Mutex<()>,
    /// Origins that have completed pairing (cached from keychain).
    paired_origins: Mutex<Vec<String>>,
    authority: Mutex<SettingsAuthority>,
    pub(crate) download_intents: Mutex<HashMap<String, DownloadIntent>>,
    used_request_nonces: Mutex<HashMap<String, Instant>>,

    pairing_window_cooldown: Duration,
    max_pending_pairings: usize,
    #[cfg(test)]
    test_secrets: Option<Mutex<HashMap<String, String>>>,
    #[cfg(test)]
    test_public_keys: Option<Mutex<HashMap<String, String>>>,
}

/// A pairing attempt in progress.
#[allow(dead_code)]
struct PendingPairing {
    /// The browser's nonce.
    nonce_browser: Vec<u8>,
    /// The companion's nonce.
    nonce_companion: Vec<u8>,
    /// When this pairing was initiated.
    created_at: Instant,
    /// The origin that initiated the pairing (from HTTP Origin header).
    origin: String,
    /// Whether the companion side has been confirmed by the user.
    companion_confirmed: bool,
    /// Browser P-256 public key registered for this pairing.
    public_key: Vec<u8>,
}

#[allow(dead_code)]
impl PairingState {
    pub fn settings_authority(&self) -> Result<MutexGuard<'_, SettingsAuthority>, String> {
        self.authority
            .lock()
            .map_err(|_| "Settings authority is unavailable. Restart the Companion.".to_owned())
    }

    fn set_settings_authority(&self, origin: Option<&str>) -> Result<(), String> {
        let mut authority = self.settings_authority()?;
        #[cfg(test)]
        if self.test_secrets.is_some() {
            authority.origin = origin.map(str::to_owned);
            authority.generation = authority.generation.wrapping_add(1);
            return Ok(());
        }
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SETTINGS_AUTHORITY_ACCOUNT)
            .map_err(|error| format!("Settings authority storage is unavailable. Check the keychain: {error}"))?;
        let serialized = serde_json::to_string(&origin).map_err(|error| format!("Settings authority cannot be encoded: {error}"))?;
        entry
            .set_password(&serialized)
            .map_err(|error| format!("Settings authority cannot be stored. Check the keychain: {error}"))?;
        authority.origin = origin.map(str::to_owned);
        authority.generation = authority.generation.wrapping_add(1);
        Ok(())
    }

    pub fn migrate_settings_authority(&self, legacy_origin: Option<&str>) -> Result<(), String> {
        let _origin_updates = self
            .origin_updates
            .lock()
            .map_err(|_| "Pairing state is unavailable. Restart the Companion.".to_owned())?;
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SETTINGS_AUTHORITY_ACCOUNT)
            .map_err(|error| format!("Settings authority storage is unavailable: {error}"))?;
        match entry.get_password() {
            Ok(value) => {
                let origin: Option<String> = serde_json::from_str(&value)
                    .map_err(|error| format!("Settings authority is invalid. Pair the intended server again: {error}"))?;
                let origins = self.get_paired_origins();
                let selected = origin
                    .as_deref()
                    .filter(|origin| origins.iter().any(|paired| paired == origin))
                    .and_then(|origin| origins.iter().find(|paired| paired.as_str() == origin).map(String::as_str))
                    .or_else(|| fallback_authority(&origins, None));
                self.set_settings_authority(selected)
            }
            Err(keyring::Error::NoEntry) => {
                let origins = self.get_paired_origins();
                let selected = legacy_origin
                    .filter(|origin| origins.iter().any(|paired| paired == origin))
                    .or_else(|| fallback_authority(&origins, None));
                self.set_settings_authority(selected)
            }
            Err(error) => Err(format!("Settings authority cannot be read. Unlock the keychain: {error}")),
        }
    }

    pub fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            last_initiated_at: Mutex::new(None),
            origin_updates: Mutex::new(()),
            paired_origins: Mutex::new(Vec::new()),
            authority: Mutex::new(SettingsAuthority::default()),
            download_intents: Mutex::new(HashMap::new()),
            used_request_nonces: Mutex::new(HashMap::new()),
            pairing_window_cooldown: PAIRING_WINDOW_COOLDOWN,
            max_pending_pairings: MAX_PENDING_PAIRINGS,
            #[cfg(test)]
            test_secrets: None,
            #[cfg(test)]
            test_public_keys: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_memory_keychain() -> Self {
        let mut state = Self::new();
        state.test_secrets = Some(Mutex::new(HashMap::new()));
        state.test_public_keys = Some(Mutex::new(HashMap::new()));
        state
    }

    #[cfg(test)]
    pub(crate) fn set_test_authority(&self, origin: Option<&str>) {
        if let Some(origin) = origin {
            let mut origins = self.paired_origins.lock().unwrap();
            if !origins.iter().any(|paired| paired == origin) {
                origins.push(origin.to_owned());
            }
        }
        let mut authority = self.settings_authority().unwrap();
        authority.origin = origin.map(str::to_owned);
        authority.generation += 1;
    }

    #[cfg(test)]
    fn new_with_limits(pairing_window_cooldown: Duration, max_pending_pairings: usize) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            last_initiated_at: Mutex::new(None),
            origin_updates: Mutex::new(()),
            paired_origins: Mutex::new(Vec::new()),
            authority: Mutex::new(SettingsAuthority::default()),
            download_intents: Mutex::new(HashMap::new()),
            used_request_nonces: Mutex::new(HashMap::new()),
            pairing_window_cooldown,
            max_pending_pairings,
            test_secrets: None,
            test_public_keys: None,
        }
    }

    /// Check if any origin is currently paired.
    pub fn has_any_pairing(&self) -> bool {
        let origins = self.paired_origins.lock().unwrap();
        !origins.is_empty()
    }

    /// Check if a specific origin is paired.
    pub fn is_origin_paired(&self, origin: &str) -> bool {
        let origins = self.paired_origins.lock().unwrap();
        origins.contains(&origin.to_string())
    }

    /// Atomically consume an authenticated request nonce while bounding retained replay state.
    pub fn consume_request_nonce(&self, nonce: &str) -> bool {
        let mut nonces = self.used_request_nonces.lock().unwrap();
        let now = Instant::now();
        nonces.retain(|_, seen_at| now.duration_since(*seen_at) < REQUEST_NONCE_CACHE_TTL);
        if nonces.contains_key(nonce) || nonces.len() >= MAX_REQUEST_NONCES {
            return false;
        }
        nonces.insert(nonce.to_owned(), now);
        true
    }

    /// Return all currently paired origins.
    pub fn get_paired_origins(&self) -> Vec<String> {
        let origins = self.paired_origins.lock().unwrap();
        origins.clone()
    }

    /// Record an origin after it completes public-key pairing.
    #[cfg(test)]
    pub fn record_verified_origin(&self, origin: &str, reason: VerifiedOriginRecordReason) {
        let _origin_updates = match self.origin_updates.lock() {
            Ok(guard) => guard,
            Err(error) => {
                warn!("Failed to record verified origin {origin}: pairing state is unavailable: {error}");
                return;
            }
        };
        self.record_verified_origin_locked(origin, reason);
    }

    #[cfg(test)]
    fn record_verified_origin_locked(&self, origin: &str, reason: VerifiedOriginRecordReason) {
        let mut origins = self.paired_origins.lock().unwrap();
        if let Some(index) = origins.iter().position(|entry| entry == origin) {
            if matches!(reason, VerifiedOriginRecordReason::PairingCompleted) {
                origins.remove(index);
                origins.push(origin.to_string());
                if let Err(e) = self.store_origins(&origins) {
                    warn!("Failed to persist paired origins list after pairing for {origin}: {e}");
                }
            }
            return;
        }

        origins.push(origin.to_string());
        if let Err(e) = self.store_origins(&origins) {
            warn!("Failed to persist paired origins list after pairing for {origin}: {e}");
        }

        info!("Recorded paired origin during pairing completion: {origin}");
    }

    /// Test helper for callers that only need a pending pairing transaction.
    #[cfg(test)]
    pub fn initiate(&self, nonce_browser_hex: &str, origin: &str) -> Result<(String, String, String), PairingInitiateError> {
        use base64::Engine;
        use p256::ecdsa::SigningKey;

        let signing_key = SigningKey::from_bytes((&[1u8; 32]).into()).expect("fixed test key is valid");
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        self.initiate_with_public_key(nonce_browser_hex, &public_key, origin)
    }

    /// Start a new pairing, binding the transaction to the browser public key.
    pub fn initiate_with_public_key(
        &self,
        nonce_browser_hex: &str,
        public_key_b64: &str,
        origin: &str,
    ) -> Result<(String, String, String), PairingInitiateError> {
        use base64::Engine;

        let public_key = base64::engine::general_purpose::STANDARD
            .decode(public_key_b64)
            .map_err(|_| PairingInitiateError::Validation("Invalid public key encoding".to_string()))?;
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key)
            .map_err(|_| PairingInitiateError::Validation("Invalid P-256 public key".to_string()))?;
        let nonce_browser = hex::decode(nonce_browser_hex)
            .map_err(|_| PairingInitiateError::Validation("Invalid hex encoding for nonce_browser".to_string()))?;

        if nonce_browser.len() != 32 {
            return Err(PairingInitiateError::Validation(
                "nonce_browser must be 32 bytes (64 hex chars)".to_string(),
            ));
        }

        // Clean up expired pairings before applying guardrails.
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, p| p.created_at.elapsed() < PAIRING_TIMEOUT);

        if pending.values().any(|pairing| pairing.origin == origin) {
            return Err(PairingInitiateError::RateLimited(
                "A pairing request for this origin is already waiting for approval".to_string(),
            ));
        }

        if pending.len() >= self.max_pending_pairings {
            return Err(PairingInitiateError::RateLimited(
                "Another pairing request is already waiting for approval".to_string(),
            ));
        }

        let mut last_initiated_at = self.last_initiated_at.lock().unwrap();
        if let Some(last_request_at) = *last_initiated_at {
            let elapsed = last_request_at.elapsed();
            if elapsed < self.pairing_window_cooldown {
                let retry_after_seconds = (self.pairing_window_cooldown - elapsed).as_secs().max(1);
                return Err(PairingInitiateError::RateLimited(format!(
                    "Pairing was requested too recently. Try again in {retry_after_seconds} second(s)"
                )));
            }
        }

        // Generate companion nonce (32 random bytes)
        let nonce_companion: Vec<u8> = (0..32).map(|_| rand_byte()).collect();
        let nonce_companion_hex = hex::encode(&nonce_companion);

        // Compute pairing code: SHA-256(nonce_browser || nonce_companion), first 6 hex chars uppercased
        let code = compute_pairing_code(&nonce_browser, &nonce_companion);

        let pairing_id = Uuid::new_v4().to_string();

        pending.insert(
            pairing_id.clone(),
            PendingPairing {
                nonce_browser,
                nonce_companion,
                created_at: Instant::now(),
                origin: origin.to_string(),
                companion_confirmed: false,
                public_key,
            },
        );
        *last_initiated_at = Some(Instant::now());

        info!("Pairing initiated: id={pairing_id}, origin={origin}");

        Ok((pairing_id, nonce_companion_hex, code))
    }

    /// Check whether an origin currently has a non-expired pending pairing.
    pub fn has_pending_pairing_for_origin(&self, origin: &str) -> bool {
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, p| p.created_at.elapsed() < PAIRING_TIMEOUT);
        pending.values().any(|pairing| pairing.origin == origin)
    }

    /// Mark the companion side of a pairing as confirmed by the user.
    pub fn companion_confirm(&self, pairing_id: &str) -> Result<(), String> {
        let mut pending = self.pending.lock().unwrap();
        let pairing = pending
            .get_mut(pairing_id)
            .ok_or_else(|| "Unknown or expired pairing".to_string())?;

        if pairing.created_at.elapsed() >= PAIRING_TIMEOUT {
            pending.remove(pairing_id);
            return Err("Pairing has expired".to_string());
        }

        pairing.companion_confirmed = true;
        info!("Pairing companion-confirmed: id={pairing_id}");
        Ok(())
    }

    /// Mark the companion side of a pairing as rejected by the user.
    pub fn companion_reject(&self, pairing_id: &str) {
        let mut pending = self.pending.lock().unwrap();
        pending.remove(pairing_id);
        info!("Pairing companion-rejected: id={pairing_id}");
    }

    /// Cancel a pending pairing from the browser side, scoped to the initiating origin.
    pub fn cancel(&self, pairing_id: &str, origin: &str) -> Result<(), String> {
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, p| p.created_at.elapsed() < PAIRING_TIMEOUT);

        let pairing = pending.get(pairing_id).ok_or_else(|| "Unknown or expired pairing".to_string())?;

        if pairing.origin != origin {
            return Err("Pairing does not belong to this origin".to_string());
        }

        pending.remove(pairing_id);
        info!("Pairing browser-cancelled: id={pairing_id}, origin={origin}");
        Ok(())
    }

    /// Complete a public-key pairing after both the browser and Companion approved it.
    pub fn confirm_public_key(&self, pairing_id: &str, origin: &str, public_key_b64: &str) -> Result<(), String> {
        use base64::Engine;

        let mut pending = self.pending.lock().unwrap();
        let pairing = pending.get(pairing_id).ok_or_else(|| "Unknown or expired pairing".to_string())?;
        if pairing.origin != origin {
            return Err("Pairing does not belong to this origin".to_string());
        }
        if pairing.created_at.elapsed() >= PAIRING_TIMEOUT {
            pending.remove(pairing_id);
            return Err("Pairing has expired".to_string());
        }
        let expected_key = &pairing.public_key;
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(public_key_b64)
            .map_err(|_| "Invalid public key encoding".to_string())?;
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key).map_err(|_| "Invalid P-256 public key".to_string())?;
        if &public_key != expected_key {
            return Err("Public key does not match the pairing request".to_string());
        }
        if !pairing.companion_confirmed {
            return Err("Waiting for companion confirmation".to_string());
        }
        let pairing = pending.remove(pairing_id).ok_or_else(|| "Unknown or expired pairing".to_string())?;
        drop(pending);

        let _origin_updates = self
            .origin_updates
            .lock()
            .map_err(|_| "Pairing state is unavailable. Restart the Companion.".to_owned())?;
        self.store_public_key(&pairing.origin, public_key_b64)?;
        {
            let mut cached_origins = self.paired_origins.lock().unwrap();
            let mut origins = cached_origins.clone();
            origins.retain(|entry| entry != &pairing.origin);
            origins.push(pairing.origin.clone());
            self.store_origins(&origins)?;
            *cached_origins = origins;
        }
        self.set_settings_authority(Some(&pairing.origin))?;
        info!("Public-key pairing completed for origin {}", pairing.origin);
        Ok(())
    }

    /// Load paired origins from the keychain on startup.
    pub fn load_from_keychain(&self) {
        let stored_origins = match load_paired_origins_from_keychain() {
            Ok(origins) => origins,
            Err(e) => {
                warn!("Failed to load paired origins from keychain: {e}");
                Vec::new()
            }
        };

        let mut verified_origins = Vec::new();
        for origin in stored_origins {
            if get_legacy_hmac_secret_from_keychain(&origin).is_ok() || get_public_key_from_keychain(&origin).is_ok() {
                verified_origins.push(origin);
            } else {
                warn!("Skipping paired origin without a readable stored pairing credential");
            }
        }

        if let Ok(mut origins) = self.paired_origins.lock() {
            *origins = verified_origins.clone();
        }

        if let Err(e) = store_paired_origins_in_keychain(&verified_origins) {
            warn!("Failed to resync paired origins list in keychain: {e}");
        }

        info!("Pairing state initialized with {} paired origin(s)", verified_origins.len());
    }

    /// Retrieve the registered P-256 public key for an exact paired browser origin.
    pub fn get_public_key_for_origin(&self, origin: &str) -> Option<String> {
        if !self.paired_origins.lock().ok()?.iter().any(|paired| paired == origin) {
            return None;
        }
        #[cfg(test)]
        let encoded = if let Some(keys) = &self.test_public_keys {
            keys.lock().ok()?.get(origin).cloned()?
        } else {
            get_public_key_from_keychain(origin).ok()?
        };
        #[cfg(not(test))]
        let encoded = get_public_key_from_keychain(origin).ok()?;
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.decode(&encoded).ok()?;
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).ok()?;
        Some(encoded)
    }

    fn store_public_key(&self, origin: &str, public_key: &str) -> Result<(), String> {
        #[cfg(test)]
        if let Some(keys) = &self.test_public_keys {
            keys.lock()
                .map_err(|_| "Test keychain is unavailable".to_owned())?
                .insert(origin.to_owned(), public_key.to_owned());
            return Ok(());
        }
        store_public_key_in_keychain(origin, public_key)
    }

    fn store_origins(&self, origins: &[String]) -> Result<(), String> {
        #[cfg(test)]
        if self.test_secrets.is_some() {
            return Ok(());
        }
        store_paired_origins_in_keychain(origins)
    }

    /// Get a pending pairing by ID (for the companion UI to display the code).
    pub fn get_pending_code(&self, pairing_id: &str) -> Option<String> {
        let pending = self.pending.lock().unwrap();
        pending
            .get(pairing_id)
            .map(|p| compute_pairing_code(&p.nonce_browser, &p.nonce_companion))
    }

    /// Get all pending pairing IDs and their origins (for the companion UI).
    pub fn get_pending_pairings(&self) -> Vec<(String, String, String)> {
        let pending = self.pending.lock().unwrap();
        pending
            .iter()
            .filter(|(_, p)| p.created_at.elapsed() < PAIRING_TIMEOUT && !p.companion_confirmed)
            .map(|(id, p)| {
                let code = compute_pairing_code(&p.nonce_browser, &p.nonce_companion);
                (id.clone(), p.origin.clone(), code)
            })
            .collect()
    }

    /// Get the initiating origin for a pending pairing ID.
    pub fn get_pending_origin(&self, pairing_id: &str) -> Option<String> {
        let pending = self.pending.lock().unwrap();
        pending
            .get(pairing_id)
            .filter(|pairing| pairing.created_at.elapsed() < PAIRING_TIMEOUT)
            .map(|pairing| pairing.origin.clone())
    }

    /// Remove pairing for a specific origin.
    pub fn unpair(&self, origin: &str) -> Result<(), String> {
        let had_public_key = self.get_public_key_for_origin(origin).is_some();
        let result = self.unpair_with(origin, store_paired_origins_in_keychain, delete_legacy_hmac_secret_from_keychain);
        if result.is_ok() && had_public_key {
            #[cfg(test)]
            if let Some(keys) = &self.test_public_keys {
                if let Ok(mut keys) = keys.lock() {
                    keys.remove(origin);
                }
            }
            #[cfg(not(test))]
            if let Err(error) = delete_public_key_from_keychain(origin) {
                warn!("Failed to remove public key from keychain for {origin}: {error}");
            }
        }
        result
    }

    fn unpair_with(
        &self,
        origin: &str,
        store_origins: impl FnOnce(&[String]) -> Result<(), String>,
        delete_secret: impl FnOnce(&str) -> Result<(), String>,
    ) -> Result<(), String> {
        let _origin_updates = self
            .origin_updates
            .lock()
            .map_err(|_| "Pairing state is unavailable. Restart the Companion.".to_owned())?;
        let origins = self.get_paired_origins();
        let mut remaining = origins.clone();
        remaining.retain(|paired| paired != origin);

        let authority = self.settings_authority()?;
        if authority.origin.as_deref() == Some(origin) {
            drop(authority);
            self.set_settings_authority(fallback_authority(&remaining, None))?;
        } else if !origins.iter().any(|paired| paired == origin) {
            return Ok(());
        }

        if let Err(e) = store_origins(&remaining) {
            warn!("Failed to persist paired origins list after unpair: {e}");
        }

        if let Err(e) = delete_secret(origin) {
            warn!("Failed to remove secret from keychain for {origin}: {e}");
        }

        let mut cached_origins = self.paired_origins.lock().unwrap();
        *cached_origins = remaining;
        drop(cached_origins);
        self.download_intents.lock().unwrap().retain(|_, intent| intent.origin != origin);

        info!("Unpaired origin: {origin}");
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn unpair_for_test(&self, origin: &str) -> Result<(), String> {
        // Changing the authority requires keychain access.
        assert_ne!(self.settings_authority()?.origin.as_deref(), Some(origin));
        let result = self.unpair_with(origin, |_| Ok(()), |_| Ok(()));
        if let Some(keys) = &self.test_public_keys {
            keys.lock().unwrap().remove(origin);
        }
        result
    }
}

/// Compute the 6-character pairing code from both nonces.
fn compute_pairing_code(nonce_browser: &[u8], nonce_companion: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nonce_browser);
    hasher.update(nonce_companion);
    let hash = hasher.finalize();
    hex::encode(&hash[..3]).to_uppercase()
}

// ─── Keychain operations ─────────────────────────────────────────────────────

/// Account namespace for origin-bound ECDSA public keys. Keep these separate from
/// legacy HMAC entries so the public key can never be mistaken for an HMAC secret.
fn public_key_account(origin: &str) -> String {
    format!("ecdsa:{origin}")
}

/// Store a browser public key in the OS keychain under its exact origin account.
fn store_public_key_in_keychain(origin: &str, public_key: &str) -> Result<(), String> {
    let account = public_key_account(origin);
    let entry = keyring::Entry::new(KEYRING_SERVICE, &account).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    entry
        .set_password(public_key)
        .map_err(|e| format!("Keyring set public key failed: {e}"))?;
    Ok(())
}

/// Retrieve the browser public key stored for an origin from the OS keychain.
fn get_public_key_from_keychain(origin: &str) -> Result<String, String> {
    let account = public_key_account(origin);
    let entry = keyring::Entry::new(KEYRING_SERVICE, &account).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    entry.get_password().map_err(|e| format!("Keyring get public key failed: {e}"))
}

#[cfg(not(test))]
fn delete_public_key_from_keychain(origin: &str) -> Result<(), String> {
    let account = public_key_account(origin);
    let entry = keyring::Entry::new(KEYRING_SERVICE, &account).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    entry
        .delete_credential()
        .map_err(|e| format!("Keyring delete public key failed: {e}"))
}

/// Persist the list of paired origins in the OS keychain.
fn store_paired_origins_in_keychain(origins: &[String]) -> Result<(), String> {
    let entry =
        keyring::Entry::new(KEYRING_SERVICE, KEYRING_PAIRED_ORIGINS_ACCOUNT).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    let serialized = serde_json::to_string(origins).map_err(|e| format!("Failed to serialize paired origins: {e}"))?;
    entry
        .set_password(&serialized)
        .map_err(|e| format!("Keyring set_password failed: {e}"))?;
    Ok(())
}

/// Load the persisted list of paired origins from the OS keychain.
fn load_paired_origins_from_keychain() -> Result<Vec<String>, String> {
    let entry =
        keyring::Entry::new(KEYRING_SERVICE, KEYRING_PAIRED_ORIGINS_ACCOUNT).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    let serialized = match entry.get_password() {
        Ok(value) => value,
        Err(keyring::Error::NoEntry) => return Ok(Vec::new()),
        Err(e) => return Err(format!("Keyring get_password failed: {e}")),
    };

    serde_json::from_str(&serialized).map_err(|e| format!("Failed to deserialize paired origins: {e}"))
}

/// Read a legacy HMAC secret only to preserve old pairing metadata on startup.
/// This value is never used for request authentication.
fn get_legacy_hmac_secret_from_keychain(origin: &str) -> Result<String, String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, origin).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    entry.get_password().map_err(|e| format!("Keyring get_password failed: {e}"))
}

/// Delete a legacy HMAC entry during explicit unpair.
#[allow(dead_code)]
fn delete_legacy_hmac_secret_from_keychain(origin: &str) -> Result<(), String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, origin).map_err(|e| format!("Keyring entry creation failed: {e}"))?;
    entry.delete_credential().map_err(|e| format!("Keyring delete failed: {e}"))
}

/// Take a byte from a v4 UUID to build the temporary pairing nonce.
fn rand_byte() -> u8 {
    Uuid::new_v4().as_bytes()[0]
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread::sleep;

    use super::*;

    const NONCE_A: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const NONCE_B: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
    const NONCE_C: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    #[test]
    fn rejects_second_pending_pairing_for_same_origin() {
        let pairing = PairingState::new_with_limits(Duration::ZERO, 1);

        pairing.initiate(NONCE_A, "https://sambee.example").unwrap();

        let err = pairing.initiate(NONCE_B, "https://sambee.example").unwrap_err();
        assert!(matches!(err, PairingInitiateError::RateLimited(_)));
        assert!(err.to_string().contains("already waiting for approval"));
    }

    #[test]
    fn rejects_new_pairing_while_another_origin_is_pending() {
        let pairing = PairingState::new_with_limits(Duration::ZERO, 1);

        pairing.initiate(NONCE_A, "https://sambee.example").unwrap();

        let err = pairing.initiate(NONCE_B, "https://other.example").unwrap_err();
        assert!(matches!(err, PairingInitiateError::RateLimited(_)));
        assert!(err.to_string().contains("Another pairing request"));
    }

    #[test]
    fn enforces_short_cooldown_between_pairing_windows() {
        let pairing = PairingState::new_with_limits(Duration::from_millis(50), 1);

        let (pairing_id, _, _) = pairing.initiate(NONCE_A, "https://sambee.example").unwrap();
        pairing.cancel(&pairing_id, "https://sambee.example").unwrap();

        let err = pairing.initiate(NONCE_B, "https://sambee.example").unwrap_err();
        assert!(matches!(err, PairingInitiateError::RateLimited(_)));
        assert!(err.to_string().contains("too recently"));

        sleep(Duration::from_millis(60));

        let result = pairing.initiate(NONCE_C, "https://sambee.example");
        assert!(result.is_ok());
    }

    #[test]
    fn returns_origin_for_pending_pairing_id() {
        let pairing = PairingState::new_with_limits(Duration::ZERO, 1);

        let (pairing_id, _, _) = pairing.initiate(NONCE_A, "https://sambee.example").unwrap();

        assert_eq!(pairing.get_pending_origin(&pairing_id).as_deref(), Some("https://sambee.example"));
        assert!(pairing.get_pending_origin("missing-id").is_none());
    }

    #[test]
    fn rejects_public_key_confirmation_for_different_origin() {
        use base64::Engine;
        use p256::ecdsa::SigningKey;

        let pairing = PairingState::new_with_memory_keychain();
        let origin = "https://sambee.example";
        let signing_key = SigningKey::from_bytes((&[4u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let (pairing_id, _, _) = pairing.initiate_with_public_key(NONCE_A, &public_key, origin).unwrap();
        pairing.companion_confirm(&pairing_id).unwrap();

        let err = pairing
            .confirm_public_key(&pairing_id, "https://other.example", &public_key)
            .unwrap_err();
        assert!(err.contains("does not belong to this origin"));
        assert_eq!(pairing.get_pending_origin(&pairing_id).as_deref(), Some(origin));
    }

    #[test]
    fn public_keys_are_registered_only_for_the_confirmed_origin() {
        use base64::Engine;
        use p256::ecdsa::SigningKey;

        let pairing = PairingState::new_with_memory_keychain();
        let origin = "https://sambee.example";
        let signing_key = SigningKey::from_bytes((&[2u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let (pairing_id, _, _) = pairing.initiate_with_public_key(NONCE_A, &public_key, origin).unwrap();
        assert!(pairing.get_public_key_for_origin(origin).is_none());
        pairing.companion_confirm(&pairing_id).unwrap();
        pairing.confirm_public_key(&pairing_id, origin, &public_key).unwrap();
        assert!(pairing.confirm_public_key(&pairing_id, origin, &public_key).is_err());

        assert_eq!(pairing.get_public_key_for_origin(origin).as_deref(), Some(public_key.as_str()));
        assert!(!pairing.test_secrets.as_ref().unwrap().lock().unwrap().contains_key(origin));
        assert!(pairing.get_public_key_for_origin("https://other.example").is_none());
        assert!(pairing.get_public_key_for_origin(origin).is_some());
    }

    #[test]
    fn unpaired_public_key_is_not_available_even_if_stale_credential_remains() {
        use base64::Engine;
        use p256::ecdsa::SigningKey;

        let pairing = PairingState::new_with_memory_keychain();
        let origin = "https://sambee.example";
        let signing_key = SigningKey::from_bytes((&[3u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let (pairing_id, _, _) = pairing.initiate_with_public_key(NONCE_A, &public_key, origin).unwrap();
        pairing.companion_confirm(&pairing_id).unwrap();
        pairing.confirm_public_key(&pairing_id, origin, &public_key).unwrap();

        pairing.unpair_with(origin, |_| Ok(()), |_| Ok(())).unwrap();

        assert!(pairing.test_public_keys.as_ref().unwrap().lock().unwrap().contains_key(origin));
        assert!(pairing.get_public_key_for_origin(origin).is_none());
    }

    #[test]
    fn replay_cache_rejects_reuse_and_never_grows_past_its_limit() {
        let pairing = PairingState::new();
        assert!(pairing.consume_request_nonce("origin\nfirst"));
        assert!(!pairing.consume_request_nonce("origin\nfirst"));
        for index in 1..MAX_REQUEST_NONCES {
            assert!(pairing.consume_request_nonce(&format!("origin\n{index}")));
        }
        assert_eq!(pairing.used_request_nonces.lock().unwrap().len(), MAX_REQUEST_NONCES);
        assert!(!pairing.consume_request_nonce("origin\nover-capacity"));
    }

    #[test]
    fn unpair_removes_only_the_requested_origin() {
        let pairing = PairingState::new_with_limits(Duration::ZERO, 1);

        pairing.record_verified_origin("https://sambee.example", VerifiedOriginRecordReason::PairingCompleted);
        pairing.record_verified_origin("https://other.example", VerifiedOriginRecordReason::PairingCompleted);

        pairing.unpair("https://sambee.example").unwrap();

        assert_eq!(pairing.get_paired_origins(), vec!["https://other.example".to_string()]);
    }

    #[test]
    fn fallback_authority_selects_the_last_remaining_origin() {
        let origins = vec![
            "https://first.example".to_string(),
            "https://second.example".to_string(),
            "https://third.example".to_string(),
        ];
        assert_eq!(fallback_authority(&[], None), None);
        assert_eq!(
            fallback_authority(&origins, Some("https://third.example")),
            Some("https://second.example")
        );
        assert_eq!(
            fallback_authority(&origins, Some("https://first.example")),
            Some("https://third.example")
        );
    }

    #[test]
    fn repeated_pairing_moves_origin_to_the_end() {
        let pairing = PairingState::new_with_limits(Duration::ZERO, 1);
        pairing.record_verified_origin("https://first.example", VerifiedOriginRecordReason::PairingCompleted);
        pairing.record_verified_origin("https://second.example", VerifiedOriginRecordReason::PairingCompleted);
        pairing.record_verified_origin("https://first.example", VerifiedOriginRecordReason::PairingCompleted);

        assert_eq!(
            pairing.get_paired_origins(),
            vec!["https://second.example".to_string(), "https://first.example".to_string()]
        );
    }

    #[test]
    fn concurrent_pairing_and_unpairing_preserve_new_authority() {
        use base64::Engine;
        use p256::ecdsa::SigningKey;

        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        let pairing = Arc::new(PairingState::new_with_limits(Duration::ZERO, 1));
        let first = "https://first.example";
        let second = "https://second.example";
        let third = "https://third.example";
        pairing.record_verified_origin(first, VerifiedOriginRecordReason::PairingCompleted);
        pairing.record_verified_origin(second, VerifiedOriginRecordReason::PairingCompleted);
        pairing.set_test_authority(Some(second));

        let signing_key = SigningKey::from_bytes((&[5u8; 32]).into()).unwrap();
        let public_key = base64::engine::general_purpose::STANDARD.encode(signing_key.verifying_key().to_encoded_point(false).as_bytes());
        let (pairing_id, _, _) = pairing.initiate_with_public_key(NONCE_C, &public_key, third).unwrap();
        pairing.companion_confirm(&pairing_id).unwrap();

        let barrier = Arc::new(Barrier::new(3));
        let pairing_to_confirm = Arc::clone(&pairing);
        let confirm_barrier = Arc::clone(&barrier);
        let public_key_to_confirm = public_key.clone();
        let confirm = std::thread::spawn(move || {
            confirm_barrier.wait();
            pairing_to_confirm
                .confirm_public_key(&pairing_id, third, &public_key_to_confirm)
                .unwrap();
        });

        let pairing_to_unpair = Arc::clone(&pairing);
        let unpair_barrier = Arc::clone(&barrier);
        let unpair = std::thread::spawn(move || {
            unpair_barrier.wait();
            pairing_to_unpair.unpair(second).unwrap();
        });

        barrier.wait();
        confirm.join().unwrap();
        unpair.join().unwrap();

        assert_eq!(pairing.get_paired_origins(), vec![first.to_string(), third.to_string()]);
        assert_eq!(pairing.settings_authority().unwrap().origin.as_deref(), Some(third));
    }

    #[test]
    fn migration_repairs_missing_authority_from_most_recent_pairing() {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        let pairing = PairingState::new_with_limits(Duration::ZERO, 1);
        pairing.record_verified_origin("https://first.example", VerifiedOriginRecordReason::PairingCompleted);
        pairing.record_verified_origin("https://second.example", VerifiedOriginRecordReason::PairingCompleted);

        pairing.migrate_settings_authority(None).unwrap();

        assert_eq!(
            pairing.settings_authority().unwrap().origin.as_deref(),
            Some("https://second.example")
        );
    }
}
