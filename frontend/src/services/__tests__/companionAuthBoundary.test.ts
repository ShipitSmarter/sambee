import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { mockAxiosInstance } = vi.hoisted(() => ({
  mockAxiosInstance: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    request: vi.fn(),
    interceptors: {
      request: { use: vi.fn(), eject: vi.fn() },
      response: { use: vi.fn(), eject: vi.fn() },
    },
  },
}));

vi.mock("axios", () => ({
  default: {
    create: vi.fn(() => mockAxiosInstance),
    isAxiosError: vi.fn((error: unknown) => Boolean(error && typeof error === "object" && "isAxiosError" in error)),
    isCancel: vi.fn(() => false),
  },
}));

import apiService from "../api";

const fetchMock = vi.fn<typeof fetch>();

function decodeBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

describe("Companion HTTP request boundary", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.stubGlobal("fetch", fetchMock);
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it("signs the exact JSON bytes sent by a direct Companion fetch", async () => {
    const body = JSON.stringify({ drive: "test", path: "files.zip", member_path: "inner/report.txt" });
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ url: "/api/download-intents/test" }), { status: 200 }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    await apiService.downloadArchiveMember("local-drive:test", "files.zip", "inner/report.txt", "report.txt");

    const [requestUrl, requestInit] = fetchMock.mock.calls[0]!;
    expect(requestUrl).toBe("http://localhost:21549/api/download-intents");
    expect(requestInit?.body).toBe(body);
    const headers = requestInit?.headers as Record<string, string>;
    expect(headers["X-Companion-Key"]).toBeTruthy();
    expect(headers["X-Companion-Signature"]).toBeTruthy();
    expect(headers["X-Companion-Nonce"]).toBeTruthy();

    const publicKey = await crypto.subtle.importKey(
      "raw",
      decodeBase64(headers["X-Companion-Key"]!).buffer as ArrayBuffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const bodyHash = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)))));
    expect(headers["X-Companion-Body-SHA256"]).toBe(bodyHash);
    const canonical = `${window.location.origin}\n${headers["X-Companion-Timestamp"]}\n${headers["X-Companion-Nonce"]}\nPOST\n/api/download-intents\n${bodyHash}`;
    await expect(
      crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        publicKey,
        decodeBase64(headers["X-Companion-Signature"]!).buffer as ArrayBuffer,
        new TextEncoder().encode(canonical)
      )
    ).resolves.toBe(true);
    expect(click).toHaveBeenCalledOnce();
    click.mockRestore();
  });
});
