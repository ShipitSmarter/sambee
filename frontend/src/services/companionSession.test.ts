import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CompanionSession, canSignCompanionRequests } from "./companionSession";

function createIndexedDbStub() {
  type TestRequest = { result?: unknown; onsuccess?: () => void };
  type TestStore = {
    get: (key: string) => TestRequest;
    put: (value: { id: string }) => void;
    delete: (key: string) => void;
  };
  type TestTransaction = { oncomplete: (() => void) | null; objectStore: () => TestStore };

  const records = new Map<string, unknown>();
  const database = {
    createObjectStore: vi.fn(),
    transaction: () => {
      const transaction: TestTransaction = {
        oncomplete: null,
        objectStore: () => ({
          get: (key: string) => {
            const request: { result?: unknown; onsuccess?: () => void } = {};
            queueMicrotask(() => {
              request.result = records.get(key);
              request.onsuccess?.();
            });
            return request;
          },
          put: (value: { id: string }) => {
            records.set(value.id, value);
            queueMicrotask(() => transaction.oncomplete?.());
          },
          delete: (key: string) => {
            records.delete(key);
            queueMicrotask(() => transaction.oncomplete?.());
          },
        }),
      };
      return transaction;
    },
  };
  const factory = {
    open: () => {
      const request: {
        result: typeof database;
        onupgradeneeded?: () => void;
        onsuccess?: () => void;
      } = { result: database };
      queueMicrotask(() => {
        request.onupgradeneeded?.();
        request.onsuccess?.();
      });
      return request;
    },
  };
  return { factory: factory as unknown as IDBFactory };
}

beforeEach(() => vi.stubGlobal("isSecureContext", true));
afterEach(() => vi.unstubAllGlobals());

describe("Companion signing context", () => {
  it("requires isSecureContext to be explicitly true", () => {
    vi.stubGlobal("isSecureContext", undefined);

    expect(canSignCompanionRequests()).toBe(false);
  });
});

describe("CompanionSession", () => {
  it("publishes revised snapshots when pairing state or drives change", () => {
    const session = new CompanionSession();
    const listener = vi.fn();
    const unsubscribe = session.subscribe(listener);

    session.setState("paired", [{ driveId: "c", name: "System", path: "" }]);

    expect(listener).toHaveBeenCalledOnce();
    expect(session.getSnapshot()).toMatchObject({
      status: "paired",
      revision: 1,
      drives: [{ driveId: "c", name: "System" }],
    });

    unsubscribe();
    session.setState("unavailable");
    expect(listener).toHaveBeenCalledOnce();
  });

  it("does not publish when the companion state is unchanged", () => {
    const session = new CompanionSession();
    const listener = vi.fn();
    session.subscribe(listener);
    const drives = [{ driveId: "c", name: "System", path: "" }];

    session.setState("paired", drives);
    const firstSnapshot = session.getSnapshot();
    session.setState("paired", [...drives]);

    expect(listener).toHaveBeenCalledOnce();
    expect(session.getSnapshot()).toBe(firstSnapshot);
  });

  it("marks a key as persisted only after IndexedDB confirms the write", async () => {
    const { factory } = createIndexedDbStub();
    vi.stubGlobal("indexedDB", factory);
    const session = new CompanionSession();

    await session.ensureKeyPair();

    expect(session.getKeyPersistenceStatus()).toBe("persisted");
    expect(session.hasSigningKey()).toBe(true);
  });

  it("tracks when IndexedDB rejects persistence but keeps only an in-memory non-exportable key", async () => {
    vi.stubGlobal("indexedDB", {
      open: () => {
        throw new Error("IndexedDB unavailable");
      },
    });
    const session = new CompanionSession();
    const setItem = vi.spyOn(Storage.prototype, "setItem");

    const keyPair = await session.ensureKeyPair();

    expect(keyPair.privateKey.extractable).toBe(false);
    expect(session.getKeyPersistenceStatus()).toBe("session-only");
    expect(session.hasSigningKey()).toBe(true);
    expect(localStorage.length).toBe(0);
    expect(setItem).not.toHaveBeenCalled();
    session.clearPairing();
  });

  it("removes a legacy secret only on explicit clear without reading it", () => {
    const session = new CompanionSession();
    localStorage.setItem("companion_secret", "legacy-value");
    const getItem = vi.spyOn(Storage.prototype, "getItem");

    session.clearPairing();

    expect(getItem).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
  });

  it("still clears pairing state if legacy localStorage cleanup is blocked", () => {
    const session = new CompanionSession();
    session.setState("paired");
    const removeItem = vi.spyOn(localStorage, "removeItem").mockImplementation(() => {
      throw new DOMException("Storage is blocked", "SecurityError");
    });

    try {
      expect(() => session.clearPairing()).not.toThrow();
      expect(session.getSnapshot().status).toBe("unpaired");
      expect(session.hasSigningKey()).toBe(false);
    } finally {
      removeItem.mockRestore();
    }
  });

  it("creates a signed WebSocket authentication frame from the canonical request headers", async () => {
    const session = new CompanionSession();
    const headers = {
      "X-Companion-Key": "public-key",
      "X-Companion-Signature": "signature",
      "X-Companion-Timestamp": "1700000000",
      "X-Companion-Nonce": "nonce",
      "X-Companion-Body-SHA256": "empty-body-hash",
    };
    const signing = vi.spyOn(session, "getSigningHeaders").mockResolvedValue(headers);

    const frame = JSON.parse(await session.buildWebSocketAuthFrame("ws://localhost:21549/api/ws"));

    expect(signing).toHaveBeenCalledWith("GET", "ws://localhost:21549/api/ws");
    expect(frame).toEqual({
      action: "authenticate",
      key: headers["X-Companion-Key"],
      signature: headers["X-Companion-Signature"],
      timestamp: headers["X-Companion-Timestamp"],
      nonce: headers["X-Companion-Nonce"],
      body_sha256: headers["X-Companion-Body-SHA256"],
    });
  });

  it("shares concurrent key creation so simultaneous requests use one registered public key", async () => {
    const session = new CompanionSession();
    const [first, second] = await Promise.all([session.ensureKeyPair(), session.ensureKeyPair()]);
    expect(first).toBe(second);
    expect(first.publicKey).toBe(second.publicKey);
  });

  it("keeps the private key non-exportable and avoids localStorage credential writes", async () => {
    const session = new CompanionSession();
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const keyPair = await session.ensureKeyPair();

    expect(keyPair.privateKey.extractable).toBe(false);
    expect(session.hasSigningKey()).toBe(true);
    expect(localStorage.length).toBe(0);
    expect(setItem).not.toHaveBeenCalled();

    await session.storePairing();
    expect(session.getSnapshot()).toMatchObject({ status: "paired" });
    session.clearPairing();
    expect(session.hasSigningKey()).toBe(false);
  });
});
