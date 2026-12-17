import type { CompanionDriveDescriptor, CompanionSessionSnapshot } from "./storageContracts";

export type CompanionKeyPersistenceStatus = "persisted" | "session-only" | "unavailable";

const KEY_DATABASE = "sambee-companion-auth";
const KEY_STORE = "browser-keys";
const KEY_ID = "current-origin";
const KEY_ALGORITHM: EcKeyGenParams = { name: "ECDSA", namedCurve: "P-256" };
const SIGN_ALGORITHM: EcdsaParams = { name: "ECDSA", hash: "SHA-256" };

type Listener = () => void;
type StoredKeyPair = { id: string; privateKey: CryptoKey; publicKey: CryptoKey };

export function canSignCompanionRequests(): boolean {
  return globalThis.isSecureContext === true && typeof crypto.subtle !== "undefined";
}

function haveSameDrives(left: readonly CompanionDriveDescriptor[], right: readonly CompanionDriveDescriptor[]): boolean {
  return (
    left.length === right.length &&
    left.every(
      (drive, index) => drive.driveId === right[index]?.driveId && drive.name === right[index]?.name && drive.path === right[index]?.path
    )
  );
}

function openKeyDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(KEY_DATABASE, 1);
    let blocked = false;
    request.onerror = () => reject(request.error ?? new Error("Unable to open companion key storage"));
    request.onblocked = () => {
      blocked = true;
      reject(new Error("Companion key storage is blocked by another browser connection"));
    };
    request.onupgradeneeded = () => request.result.createObjectStore(KEY_STORE, { keyPath: "id" });
    request.onsuccess = () => {
      if (blocked) {
        request.result.close();
        return;
      }
      resolve(request.result);
    };
  });
}

async function readKeyPair(): Promise<StoredKeyPair | null> {
  if (!canSignCompanionRequests() || typeof indexedDB === "undefined") return null;
  const database = await openKeyDatabase();
  return new Promise((resolve, reject) => {
    const request = database.transaction(KEY_STORE, "readonly").objectStore(KEY_STORE).get(KEY_ID);
    request.onerror = () => reject(request.error ?? new Error("Unable to read companion key"));
    request.onsuccess = () => resolve((request.result as StoredKeyPair | undefined) ?? null);
  });
}

async function writeKeyPair(keyPair: Omit<StoredKeyPair, "id">): Promise<boolean> {
  if (typeof indexedDB === "undefined") return false;
  const database = await openKeyDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(KEY_STORE, "readwrite");
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error ?? new Error("Unable to persist companion key"));
    transaction.onabort = () => reject(transaction.error ?? new Error("Unable to persist companion key"));
    transaction.objectStore(KEY_STORE).put({ id: KEY_ID, ...keyPair });
  });
  return true;
}

async function deleteKeyPair(): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const database = await openKeyDatabase();
  await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction(KEY_STORE, "readwrite");
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error ?? new Error("Unable to remove companion key"));
    transaction.onabort = () => reject(transaction.error ?? new Error("Unable to remove companion key"));
    transaction.objectStore(KEY_STORE).delete(KEY_ID);
  });
}

function toBase64(bytes: ArrayBuffer): string {
  let value = "";
  for (const byte of new Uint8Array(bytes)) value += String.fromCharCode(byte);
  return btoa(value);
}

function compareCodePoints(left: string, right: string): number {
  const leftPoints = Array.from(left, (character) => character.codePointAt(0) ?? 0);
  const rightPoints = Array.from(right, (character) => character.codePointAt(0) ?? 0);
  for (const [index, leftPoint] of leftPoints.entries()) {
    const rightPoint = rightPoints[index];
    if (rightPoint === undefined) break;
    if (leftPoint !== rightPoint) return leftPoint - rightPoint;
  }
  return leftPoints.length - rightPoints.length;
}

export class CompanionSession {
  private revision = 0;
  private snapshot: CompanionSessionSnapshot = { status: "unpaired", revision: 0, drives: [], error: null };
  private keyPersistenceStatus: CompanionKeyPersistenceStatus = "unavailable";
  private readonly listeners = new Set<Listener>();
  private keyPair: StoredKeyPair | null = null;
  private keyPairPromise: Promise<StoredKeyPair> | null = null;
  private keyEpoch = 0;

  async load(): Promise<void> {
    const epoch = this.keyEpoch;
    try {
      const stored = await readKeyPair();
      if (epoch !== this.keyEpoch) return;
      this.keyPair = stored;
      this.setKeyPersistenceStatus(stored ? "persisted" : "unavailable");
    } catch {
      if (epoch === this.keyEpoch) {
        this.keyPair = null;
        this.setKeyPersistenceStatus("unavailable");
      }
    }
  }

  getSnapshot(): CompanionSessionSnapshot {
    return this.snapshot;
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  getKeyPersistenceStatus(): CompanionKeyPersistenceStatus {
    return this.keyPersistenceStatus;
  }

  private setKeyPersistenceStatus(keyPersistenceStatus: CompanionKeyPersistenceStatus): void {
    if (this.keyPersistenceStatus === keyPersistenceStatus) return;
    this.keyPersistenceStatus = keyPersistenceStatus;
    for (const listener of this.listeners) listener();
  }

  setState(
    status: CompanionSessionSnapshot["status"],
    drives: readonly CompanionDriveDescriptor[] = [],
    error: CompanionSessionSnapshot["error"] = null
  ): void {
    if (this.snapshot.status === status && this.snapshot.error === error && haveSameDrives(this.snapshot.drives, drives)) return;
    this.revision += 1;
    this.snapshot = { ...this.snapshot, status, drives, error, revision: this.revision };
    for (const listener of this.listeners) listener();
  }

  hasSigningKey(): boolean {
    return this.keyPair !== null;
  }

  async ensureKeyPair(): Promise<StoredKeyPair> {
    if (!canSignCompanionRequests()) throw new Error("Secure companion key storage is unavailable");
    if (this.keyPair) return this.keyPair;
    if (this.keyPairPromise) return this.keyPairPromise;

    const epoch = this.keyEpoch;
    const pending = (async () => {
      try {
        this.keyPair = await readKeyPair();
      } catch {
        this.keyPair = null;
      }
      if (epoch !== this.keyEpoch) throw new Error("Companion pairing changed while loading the key");
      if (this.keyPair) {
        this.setKeyPersistenceStatus("persisted");
        return this.keyPair;
      }
      this.setKeyPersistenceStatus("unavailable");
      const generated = (await crypto.subtle.generateKey(KEY_ALGORITHM, false, ["sign", "verify"])) as CryptoKeyPair;
      const keyPair = { id: KEY_ID, privateKey: generated.privateKey, publicKey: generated.publicKey };
      if (epoch !== this.keyEpoch) throw new Error("Companion pairing changed while generating the key");
      let persisted = false;
      try {
        persisted = await writeKeyPair(keyPair);
      } catch {
        // Keep only the non-exportable session key if IndexedDB persistence fails.
      }
      if (epoch !== this.keyEpoch) {
        await deleteKeyPair().catch(() => undefined);
        throw new Error("Companion pairing changed while saving the key");
      }
      this.keyPair = keyPair;
      this.setKeyPersistenceStatus(persisted ? "persisted" : "session-only");
      return keyPair;
    })();
    this.keyPairPromise = pending;
    try {
      return await pending;
    } finally {
      if (this.keyPairPromise === pending) this.keyPairPromise = null;
    }
  }

  async getPublicKey(): Promise<string> {
    return toBase64(await crypto.subtle.exportKey("raw", (await this.ensureKeyPair()).publicKey));
  }

  async preparePairing(): Promise<string> {
    return this.getPublicKey();
  }

  async storePairing(): Promise<void> {
    await this.ensureKeyPair();
    this.setState("paired", this.snapshot.drives);
  }

  clearPairing(): void {
    this.keyEpoch += 1;
    this.keyPair = null;
    this.setKeyPersistenceStatus("unavailable");
    void deleteKeyPair().catch(() => undefined);
    try {
      localStorage.removeItem("companion_secret");
    } catch {
      // Explicit unpairing must still clear in-memory state when browser storage is blocked.
    }
    this.setState("unpaired");
  }

  async getSigningHeaders(method: string, url: string, body: string | Uint8Array = ""): Promise<Record<string, string>> {
    const keyPair = await this.ensureKeyPair();
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonceBytes = new Uint8Array(16);
    crypto.getRandomValues(nonceBytes);
    const nonce = toBase64(nonceBytes.buffer);
    const target = new URL(url, `${window.location.origin}/`);
    const parameters: [string, string][] = [...target.searchParams.entries()]
      .filter(([key]) => !["hmac", "ts", "origin", "sig", "nonce", "key", "body_sha256"].includes(key))
      .sort((left, right) => compareCodePoints(left[0], right[0]) || compareCodePoints(left[1], right[1]));
    const query = new URLSearchParams(parameters).toString();
    const path = target.pathname + (query ? `?${query}` : "");
    const bodyBytes = typeof body === "string" ? new TextEncoder().encode(body) : Uint8Array.from(body);
    const bodyHash = toBase64(await crypto.subtle.digest("SHA-256", bodyBytes));
    const payload = `${window.location.origin}\n${timestamp}\n${nonce}\n${method.toUpperCase()}\n${path}\n${bodyHash}`;
    const signature = toBase64(await crypto.subtle.sign(SIGN_ALGORITHM, keyPair.privateKey, new TextEncoder().encode(payload)));
    const publicKey = await this.getPublicKey();
    return {
      "X-Companion-Key": publicKey,
      "X-Companion-Signature": signature,
      "X-Companion-Timestamp": timestamp,
      "X-Companion-Nonce": nonce,
      "X-Companion-Body-SHA256": bodyHash,
    };
  }

  async buildWebSocketAuthFrame(url: string): Promise<string> {
    const headers = await this.getSigningHeaders("GET", url);
    return JSON.stringify({
      action: "authenticate",
      key: headers["X-Companion-Key"],
      signature: headers["X-Companion-Signature"],
      timestamp: headers["X-Companion-Timestamp"],
      nonce: headers["X-Companion-Nonce"],
      body_sha256: headers["X-Companion-Body-SHA256"],
    });
  }
}

export const companionSession = new CompanionSession();

export function subscribeToCompanionSession(listener: Listener): () => void {
  return companionSession.subscribe(listener);
}

export function getCompanionKeyPersistenceStatus(): CompanionKeyPersistenceStatus {
  return companionSession.getKeyPersistenceStatus();
}
