import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  buildCompanionWsAuthFrame,
  buildCompanionWsUrl,
  COMPANION_AUTH_PROTOCOL_VERSION,
  COMPANION_PAIR_CONFIRMATION_PENDING_CODE,
  COMPANION_PAIR_CONFIRMATION_PENDING_DETAIL,
  default as companionService,
  getCompanionAuthProtocolStatus,
  isCompanionPairingMissing,
} from "../companion";
import { companionSession } from "../companionSession";
import { getLocalDrivePairingErrorKind } from "../localDrivePairing";
import { logger } from "../logger";

describe("companion authentication protocol", () => {
  it("distinguishes older, matching, and newer Companion versions", () => {
    const health = { status: "healthy", paired: true };
    expect(getCompanionAuthProtocolStatus(health)).toBe("companion_update_required");
    expect(getCompanionAuthProtocolStatus({ ...health, auth_protocol_version: COMPANION_AUTH_PROTOCOL_VERSION - 1 })).toBe(
      "companion_update_required"
    );
    expect(getCompanionAuthProtocolStatus({ ...health, auth_protocol_version: COMPANION_AUTH_PROTOCOL_VERSION })).toBe("compatible");
    expect(getCompanionAuthProtocolStatus({ ...health, auth_protocol_version: COMPANION_AUTH_PROTOCOL_VERSION + 1 })).toBe(
      "browser_update_required"
    );
  });

  it("identifies a missing origin pairing without treating other forbidden responses as pairing errors", () => {
    expect(isCompanionPairingMissing({ response: { status: 403, data: { code: "companion_pairing_not_found" } } })).toBe(true);
    expect(isCompanionPairingMissing({ response: { status: 403, data: { detail: "Not paired with this origin" } } })).toBe(true);
    expect(isCompanionPairingMissing({ response: { status: 403, data: { detail: "Permission denied" } } })).toBe(false);
    expect(isCompanionPairingMissing({ response: { status: 500, data: { code: "companion_pairing_not_found" } } })).toBe(false);
  });
});

describe("companion WebSocket authentication URL", () => {
  it("returns a credential-free URL for a paired Companion socket", async () => {
    await companionSession.storePairing();

    const url = await buildCompanionWsUrl();

    expect(url).toBe("ws://localhost:21549/api/ws");
    expect(new URL(url!).search).toBe("");
  });

  it("signs the protocol-v3 authenticate frame for GET /api/ws", async () => {
    await companionSession.storePairing();
    const frame = JSON.parse(await buildCompanionWsAuthFrame()) as {
      action: string;
      key: string;
      signature: string;
      timestamp: string;
      nonce: string;
      body_sha256: string;
    };
    const url = await buildCompanionWsUrl();

    expect(COMPANION_AUTH_PROTOCOL_VERSION).toBe(3);
    expect(frame.action).toBe("authenticate");
    expect(frame.nonce).toHaveLength(24);
    expect(url).toBe("ws://localhost:21549/api/ws");
    expect(url).not.toMatch(/[?&](?:hmac|ts|origin|signature|key)=/i);

    const decodeBase64 = (value: string) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
    const publicKey = await crypto.subtle.importKey(
      "raw",
      decodeBase64(frame.key).buffer as ArrayBuffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const emptyBodyHash = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array()))));
    expect(frame.body_sha256).toBe(emptyBodyHash);
    const payload = `${window.location.origin}\n${frame.timestamp}\n${frame.nonce}\nGET\n/api/ws\n${emptyBodyHash}`;
    await expect(
      crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        publicKey,
        decodeBase64(frame.signature).buffer as ArrayBuffer,
        new TextEncoder().encode(payload)
      )
    ).resolves.toBe(true);
  });
});

describe("local drive listing pairing errors", () => {
  beforeEach(() => {
    localStorage.clear();
    companionSession.clearPairing();
  });

  it("does not classify errors from remote connections", () => {
    expect(getLocalDrivePairingErrorKind("remote-connection", new Error("Network Error"))).toBeNull();
  });

  it("prioritizes rejected signatures when no origin signing key is stored", () => {
    expect(
      getLocalDrivePairingErrorKind("local-drive:c", {
        response: { status: 403, data: { code: "companion_auth_signature_mismatch" } },
      })
    ).toBe("signature");
  });

  it("requires pairing when the origin key is missing or the Companion reports a missing pairing", async () => {
    expect(getLocalDrivePairingErrorKind("local-drive:c", new Error("Network Error"))).toBe("pairing_required");

    await companionSession.ensureKeyPair();
    expect(
      getLocalDrivePairingErrorKind("local-drive:c", {
        response: { status: 403, data: { code: "companion_pairing_not_found" } },
      })
    ).toBe("pairing_required");
    expect(getLocalDrivePairingErrorKind("local-drive:c", new Error("Network Error"))).toBeNull();
  });
});

describe("companion request signatures", () => {
  it("signs origin, method, canonical target, nonce, and exact JSON body with P-256", async () => {
    const body = JSON.stringify({ name: "file.txt" });
    const first = await companionSession.getSigningHeaders("GET", "http://localhost:21549/api/viewer/root/file?z=2&A=1", body);
    expect(first["X-Companion-Key"]).toBeTruthy();
    expect(first["X-Companion-Signature"]).toBeTruthy();
    expect(first["X-Companion-Body-SHA256"]).toBeTruthy();
    expect(first["X-Companion-Nonce"]).toHaveLength(24);
    expect(Object.keys(first).sort()).toEqual([
      "X-Companion-Body-SHA256",
      "X-Companion-Key",
      "X-Companion-Nonce",
      "X-Companion-Signature",
      "X-Companion-Timestamp",
    ]);
    expect(localStorage.length).toBe(0);

    const decodeBase64 = (value: string) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "raw",
      decodeBase64(first["X-Companion-Key"]!).buffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const digest = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)))));
    expect(first["X-Companion-Body-SHA256"]).toBe(digest);
    const target = "/api/viewer/root/file?A=1&z=2";
    const payload = `${window.location.origin}\n${first["X-Companion-Timestamp"]}\n${first["X-Companion-Nonce"]}\nGET\n${target}\n${digest}`;
    await expect(
      crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        decodeBase64(first["X-Companion-Signature"]!).buffer,
        new TextEncoder().encode(payload)
      )
    ).resolves.toBe(true);
    await expect(
      crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        decodeBase64(first["X-Companion-Signature"]!).buffer,
        new TextEncoder().encode(payload.replace("GET", "DELETE"))
      )
    ).resolves.toBe(false);
  });
});

const { mockAxiosInstance } = vi.hoisted(() => ({
  mockAxiosInstance: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    defaults: { baseURL: "http://localhost:21549/api" },
    interceptors: {
      request: { use: vi.fn(), eject: vi.fn() },
      response: { use: vi.fn(), eject: vi.fn() },
    },
  },
}));

vi.mock("axios", () => ({
  default: {
    create: vi.fn(() => mockAxiosInstance),
  },
}));

describe("companionService.initiatePairing", () => {
  it("does not log the pairing identity, code, or nonces", async () => {
    const pairingId = "private-pairing-identity";
    const nonceCompanion = "private-companion-nonce";
    mockAxiosInstance.post.mockResolvedValueOnce({ data: { pairing_id: pairingId, nonce_companion: nonceCompanion } });
    const info = vi.spyOn(logger, "info").mockImplementation(() => undefined);
    const result = await companionService.initiatePairing();
    expect(result.pairingId).toBe(pairingId);
    expect(result.pairingCode).toHaveLength(6);
    expect(info).toHaveBeenCalledWith("Pairing initiated", {}, "companion");
    const logged = JSON.stringify(info.mock.calls);
    for (const privateValue of [pairingId, result.pairingCode, result.nonceBrowser, nonceCompanion]) {
      expect(logged).not.toContain(privateValue);
    }
  });
});

describe("companionService.confirmPairing", () => {
  beforeEach(() => {
    localStorage.clear();
    companionSession.clearPairing();
    vi.clearAllMocks();
  });

  it("retries while the companion is still waiting for local approval", async () => {
    mockAxiosInstance.post
      .mockRejectedValueOnce({
        response: {
          data: {
            code: COMPANION_PAIR_CONFIRMATION_PENDING_CODE,
            detail: COMPANION_PAIR_CONFIRMATION_PENDING_DETAIL,
          },
        },
      })
      .mockRejectedValueOnce({
        response: {
          data: {
            code: COMPANION_PAIR_CONFIRMATION_PENDING_CODE,
            detail: COMPANION_PAIR_CONFIRMATION_PENDING_DETAIL,
          },
        },
      })
      .mockResolvedValueOnce({ data: { paired: true } });

    await companionService.confirmPairing("pair-1");

    expect(mockAxiosInstance.post).toHaveBeenCalledTimes(3);
    expect(mockAxiosInstance.post).toHaveBeenNthCalledWith(
      1,
      "/pair/confirm",
      expect.objectContaining({
        pairing_id: "pair-1",
        public_key: expect.any(String),
      })
    );
    expect(companionSession.getSnapshot().status).toBe("paired");
  });

  it("fails immediately for non-retriable confirmation errors", async () => {
    const error = { response: { data: { detail: "Pairing has expired" } } };
    mockAxiosInstance.post.mockRejectedValueOnce(error);

    await expect(companionService.confirmPairing("pair-2")).rejects.toBe(error);
    expect(mockAxiosInstance.post).toHaveBeenCalledTimes(1);
  });

  it("still retries when the companion returns only the stable pending code", async () => {
    mockAxiosInstance.post
      .mockRejectedValueOnce({
        response: {
          data: {
            code: COMPANION_PAIR_CONFIRMATION_PENDING_CODE,
            detail: "A different message should not break the retry",
          },
        },
      })
      .mockResolvedValueOnce({ data: { paired: true } });

    await companionService.confirmPairing("pair-3");

    expect(mockAxiosInstance.post).toHaveBeenCalledTimes(2);
    expect(companionSession.getSnapshot().status).toBe("paired");
  });
});

describe("companionService.getPairStatus", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("includes the current browser origin as a query fallback", async () => {
    mockAxiosInstance.get.mockResolvedValueOnce({
      data: {
        current_origin: window.location.origin,
        current_origin_paired: false,
        status: "unpaired",
      },
    });

    await companionService.getPairStatus();

    expect(mockAxiosInstance.get).toHaveBeenCalledWith("/pair/status", {
      params: { origin: window.location.origin },
    });
  });
});

describe("companionService shared settings", () => {
  beforeEach(async () => {
    localStorage.clear();
    companionSession.clearPairing();
    vi.clearAllMocks();
    await companionSession.ensureKeyPair();
  });

  it.each(["status", "challenge", "redeem"] as const)("keeps backend query options out of the signed %s request", async (operation) => {
    const signal = new AbortController().signal;
    const options = { signal, params: { browser_language: "de", browser_regional_locale: "de-CH" } };
    mockAxiosInstance.get.mockResolvedValue({ data: {} });
    mockAxiosInstance.post.mockResolvedValue({ data: {} });
    const signing = vi.spyOn(companionSession, "getSigningHeaders");

    try {
      if (operation === "status") await companionService.getSettingsStatus(options);
      else if (operation === "challenge") await companionService.requestSettingsChallenge(options);
      else await companionService.redeemSettingsGrant("opaque-grant", options);

      const [path, config] =
        operation === "status"
          ? mockAxiosInstance.get.mock.calls[0]!
          : [mockAxiosInstance.post.mock.calls[0]![0], mockAxiosInstance.post.mock.calls[0]![2]];
      const expectedBody = operation === "redeem" ? JSON.stringify({ version: 1, grant: "opaque-grant" }) : "";
      expect(signing).toHaveBeenCalledWith(operation === "status" ? "GET" : "POST", `http://localhost:21549/api${path}`, expectedBody);
      expect(config).toEqual({
        headers: expect.objectContaining({
          "X-Companion-Key": expect.any(String),
          "X-Companion-Signature": expect.any(String),
          "X-Companion-Timestamp": expect.any(String),
          "X-Companion-Nonce": expect.any(String),
          "X-Companion-Body-SHA256": expect.any(String),
        }),
        signal,
      });
    } finally {
      signing.mockRestore();
    }
  });

  it("sends an authenticated opaque grant without browser settings values", async () => {
    mockAxiosInstance.post.mockResolvedValueOnce({
      data: {
        applied: true,
        language: "en-XA",
        regional_locale: "en-GB",
        updated_at: "2026-03-22T12:00:00.000Z",
        source_origin: "http://localhost:5173",
      },
    });

    await companionService.redeemSettingsGrant("opaque-grant");
    expect(mockAxiosInstance.post).toHaveBeenCalledWith("/settings/redeem", JSON.stringify({ version: 1, grant: "opaque-grant" }), {
      headers: expect.objectContaining({
        "Content-Type": "application/json",
        "X-Companion-Key": expect.any(String),
        "X-Companion-Signature": expect.any(String),
        "X-Companion-Timestamp": expect.any(String),
        "X-Companion-Nonce": expect.any(String),
        "X-Companion-Body-SHA256": expect.any(String),
      }),
    });
  });
});

describe("companionService.createArchive", () => {
  beforeEach(async () => {
    localStorage.clear();
    companionSession.clearPairing();
    vi.clearAllMocks();
    await companionSession.ensureKeyPair();
  });

  it("forwards an abort signal for direct local archive creation", async () => {
    const controller = new AbortController();
    mockAxiosInstance.post.mockResolvedValueOnce({
      data: { files_created: 1, directories_created: 0, source_bytes: 4 },
    });

    await companionService.createArchive("c", ["source.txt"], "archive.zip", controller.signal);

    expect(mockAxiosInstance.post).toHaveBeenCalledWith(
      "/browse/c/archive",
      JSON.stringify({ source_paths: ["source.txt"], target_path: "archive.zip" }),
      {
        headers: expect.objectContaining({
          "Content-Type": "application/json",
          "X-Companion-Key": expect.any(String),
          "X-Companion-Signature": expect.any(String),
          "X-Companion-Timestamp": expect.any(String),
          "X-Companion-Nonce": expect.any(String),
          "X-Companion-Body-SHA256": expect.any(String),
        }),
        signal: controller.signal,
      }
    );
  });
});
