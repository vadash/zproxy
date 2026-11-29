import { describe, it, expect, vi, afterEach } from "vitest";
import {
  applyZcodeSigning,
  extractZcodeVerifyReason,
  parseZcodeCredential,
  signZcodeRequest,
  zcodeSigningGate,
  zcodeSigningMode,
  ZcodeSigningError,
} from "../../src/zcode-signing";
import { applyZcodeHeaders, ZCODE_APP_VERSION } from "../../src/zcode-headers";
import { UUID_RE } from "../../src/uuid";

import {
  HANDSHAKE_URL,
  GATE_CONFIG_URL,
  enc,
  hkdfBits,
  makeKeyPair,
  makePrivateCipher,
  makeProjectAccessToken,
  randomHex,
  toBase64Sync,
} from "../helpers/zcode-signing";

function mockHandshakeFetch(
  privateCipher: string | null,
  overrides: { status?: number; code?: number } = {},
) {
  const handshakeCalls: { url: string; authorization: string | null; body: unknown }[] = [];
  const spy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async (input, init) => {
      const url = input as string;
      if (url === HANDSHAKE_URL) {
        handshakeCalls.push({
          url,
          authorization: new Headers(init?.headers).get("Authorization"),
          body: JSON.parse(String(init?.body)),
        });
        if (overrides.status && overrides.status !== 200) {
          return new Response("nope", { status: overrides.status });
        }
        return Response.json(
          overrides.code
            ? { code: overrides.code, msg: "denied" }
            : { code: 200, data: { privateCipher } },
        );
      }
      throw new Error(`unexpected fetch to ${url}`);
    });
  return { spy, handshakeCalls };
}

function makeKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ]) as Promise<CryptoKeyPair>;
}

async function sha256FirstByte(message: string): Promise<number> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc(message)));
  return digest[0];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("parseZcodeCredential", () => {
  it("splits a coding-plan key on its single dot", () => {
    expect(parseZcodeCredential("abc123.sEcret")).toEqual({
      apiKeyId: "abc123",
      secret: "sEcret",
      credential: "abc123.sEcret",
      handshakeField: "apiKey",
    });
  });
  it("reads a project-access token: the token authenticates, api_key only names the key", () => {
    const token = makeProjectAccessToken("abc123");
    expect(parseZcodeCredential(token)).toEqual({
      apiKeyId: "abc123",
      secret: token,
      credential: token,
      handshakeField: "accessToken",
    });
  });
  it("rejects tokens whose header or payload is not a signing credential", () => {
    expect(
      parseZcodeCredential(
        makeProjectAccessToken("abc123", {
          header: { alg: "RS256", typ: "JWT", sign_type: "SIGN" },
        }),
      ),
    ).toBeNull();
    expect(
      parseZcodeCredential(
        makeProjectAccessToken("abc123", { payload: { token_use: "access", api_key: "abc123" } }),
      ),
    ).toBeNull();
    expect(
      parseZcodeCredential(
        makeProjectAccessToken("abc123", { payload: { token_use: "project_access", api_key: "" } }),
      ),
    ).toBeNull();
    // Three dot-separated segments that are not base64url JSON.
    expect(parseZcodeCredential("a.b.c")).toBeNull();
  });
  it("rejects missing dot, multiple dots, and empty halves", () => {
    expect(parseZcodeCredential("nosecret")).toBeNull();
    expect(parseZcodeCredential("a.b.c.d")).toBeNull();
    expect(parseZcodeCredential(".secret")).toBeNull();
    expect(parseZcodeCredential("id.")).toBeNull();
  });
});

describe("signZcodeRequest", () => {
  const apiKeyId = `test${randomHex(6)}`;
  const apiKeySecret = `sec${randomHex(8)}`;
  const credential = `${apiKeyId}.${apiKeySecret}`;

  it("performs the handshake and sets verifiable signing headers", async () => {
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, apiKeySecret, keyPair);
    const { handshakeCalls } = mockHandshakeFetch(privateCipher);
    const sessionId = crypto.randomUUID();
    const headers = new Headers({ "x-api-key": credential, "x-session-id": sessionId });
    const now = 1_788_462_171_582;

    await signZcodeRequest(headers, { now, clientVersion: "3.10.2" });

    // Handshake: raw credential auth, deterministic HMAC sig over the V4 message.
    expect(handshakeCalls).toHaveLength(1);
    const call = handshakeCalls[0];
    expect(call.authorization).toBe(credential);
    const body = call.body as { apiKey: string; nonce: string; sig: string; ts: string };
    expect(body.apiKey).toBe(credential);
    expect(body.nonce).toMatch(/^[0-9a-f]{32}$/);
    expect(body.ts).toMatch(/^\d+$/);
    const hmacKeyBytes = await hkdfBits(apiKeySecret, "getSignKey_hmac");
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      hmacKeyBytes,
      { hash: "SHA-256", name: "HMAC" },
      false,
      ["sign"],
    );
    const expectedSig = await crypto.subtle.sign(
      "HMAC",
      hmacKey,
      enc(`get_sign_key\n${apiKeyId}\n${body.ts}\n${body.nonce}`),
    );
    expect(body.sig).toBe(toBase64Sync(new Uint8Array(expectedSig)));

    // Signed request headers.
    expect(headers.get("x-client-ts")).toBe(String(now));
    expect(headers.get("x-client-nonce")).toMatch(/^[0-9a-f]{32}$/);
    const pow = headers.get("x-client-pow")!;
    expect(pow).toMatch(/^[0-9a-f]{32}$/);
    // PoW candidate must hash to a leading zero byte for powBits=8.
    const seedDigest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", enc(`${apiKeyId}\nzcode\n${sessionId}\n${now}`)),
    );
    const seedHex = [...seedDigest]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .slice(0, 32);
    expect(await sha256FirstByte(`${seedHex}\n${pow}`)).toBe(0);

    // Ed25519 sig is exactly 64 bytes; message-format verification is below.
    const sig = headers.get("x-client-sig")!;
    expect(Uint8Array.from(atob(sig), (c) => c.charCodeAt(0))).toHaveLength(64);
  });

  it("signs with the exact documented message format", async () => {
    // Unique credential: the signing-key cache is keyed by apiKeyId.
    const msgId = `msg${randomHex(6)}`;
    const msgCredential = `${msgId}.${apiKeySecret}`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(msgId, apiKeySecret, keyPair);
    mockHandshakeFetch(privateCipher);
    const sessionId = crypto.randomUUID();
    const headers = new Headers({ "x-api-key": msgCredential, "x-session-id": sessionId });
    const now = 1_788_462_200_000;
    await signZcodeRequest(headers, { now, clientVersion: "9.9.9" });

    const nonce = headers.get("x-client-nonce")!;
    const sigBytes = Uint8Array.from(atob(headers.get("x-client-sig")!), (c) => c.charCodeAt(0));
    const message = `${msgId}\n${now}\n9.9.9\n${sessionId}\n${nonce}`;
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" },
      keyPair.publicKey,
      sigBytes,
      enc(message),
    );
    expect(ok).toBe(true);
  });

  it("reuses the cached signing key across requests", async () => {
    const cacheId = `cache${randomHex(6)}`;
    const cacheCredential = `${cacheId}.${apiKeySecret}`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(cacheId, apiKeySecret, keyPair);
    const { spy } = mockHandshakeFetch(privateCipher);
    const mkHeaders = () =>
      new Headers({ "x-api-key": cacheCredential, "x-session-id": crypto.randomUUID() });
    await signZcodeRequest(mkHeaders(), { now: Date.now(), clientVersion: "3.10.2" });
    await signZcodeRequest(mkHeaders(), { now: Date.now(), clientVersion: "3.10.2" });
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("rejects missing key, malformed key, and missing session", async () => {
    mockHandshakeFetch(null);
    await expect(
      signZcodeRequest(new Headers(), { now: Date.now(), clientVersion: "3.10.2" }),
    ).rejects.toMatchObject({ message: "Zcode profile requires an X-Api-Key header" });
    await expect(
      signZcodeRequest(
        new Headers({ "x-api-key": "nodot", "x-session-id": crypto.randomUUID() }),
        { now: Date.now(), clientVersion: "3.10.2" },
      ),
    ).rejects.toBeInstanceOf(ZcodeSigningError);
    await expect(
      signZcodeRequest(new Headers({ "x-api-key": credential }), {
        now: Date.now(),
        clientVersion: "3.10.2",
      }),
    ).rejects.toMatchObject({ message: "Zcode signing requires X-Session-Id" });
  });

  it("throws on handshake failures", async () => {
    const { spy: s1 } = mockHandshakeFetch(null, { status: 500 });
    await expect(
      signZcodeRequest(
        new Headers({
          "x-api-key": `fail${randomHex(4)}.${apiKeySecret}`,
          "x-session-id": crypto.randomUUID(),
        }),
        { now: Date.now(), clientVersion: "3.10.2" },
      ),
    ).rejects.toMatchObject({ message: "Signing handshake rejected with HTTP 500" });
    expect(s1).toHaveBeenCalled();

    const { spy: s2 } = mockHandshakeFetch(null, { code: 403 });
    await expect(
      signZcodeRequest(
        new Headers({
          "x-api-key": `deny${randomHex(4)}.${apiKeySecret}`,
          "x-session-id": crypto.randomUUID(),
        }),
        { now: Date.now(), clientVersion: "3.10.2" },
      ),
    ).rejects.toMatchObject({ message: "Signing handshake rejected (code 403 denied)" });
    expect(s2).toHaveBeenCalled();
  });
});

const signingOpts = () => ({ now: Date.now(), clientVersion: "3.15.3" });

/** Gate + handshake mock for the ladder tests; every call is recorded. */
function mockLadderFetch(options: { gate?: () => Response; handshake?: () => Response }) {
  const gateCalls: number[] = [];
  const handshakeAuth: Array<string | null> = [];
  const handshakeBodies: Array<Record<string, unknown>> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input as string;
    if (url === GATE_CONFIG_URL) {
      gateCalls.push(gateCalls.length + 1);
      return options.gate?.() ??
        Response.json({ code: 0, data: { codingPlanSignature: { enable: true } } });
    }
    if (url === HANDSHAKE_URL) {
      handshakeAuth.push(new Headers(init?.headers).get("Authorization"));
      handshakeBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return options.handshake?.() ?? new Response("nope", { status: 500 });
    }
    throw new Error(`unexpected fetch to ${url}`);
  });
  return { gateCalls, handshakeAuth, handshakeBodies };
}

describe("applyZcodeSigning", () => {
  const credentialOf = (apiKeyId: string) => ({
    apiKeyId,
    secret: "sEcret",
    credential: `${apiKeyId}.sEcret`,
    handshakeField: "apiKey" as const,
  });
  const requestHeaders = (apiKeyId: string) =>
    new Headers({ "x-api-key": `${apiKeyId}.sEcret`, "x-session-id": crypto.randomUUID() });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("signs without consulting the gate under ZCODE_SIGNING=always", async () => {
    const apiKeyId = `always${randomHex(6)}`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    vi.stubEnv("ZCODE_SIGNING", "always");
    const { gateCalls } = mockLadderFetch({
      handshake: () => Response.json({ code: 200, data: { privateCipher } }),
    });
    const headers = requestHeaders(apiKeyId);

    await expect(
      applyZcodeSigning(headers, credentialOf(apiKeyId), signingOpts()),
    ).resolves.toEqual({ signed: true });
    expect(gateCalls).toEqual([]);
    expect(headers.get("x-client-sig")).toBeTruthy();
  });

  it("keeps requests unsigned under ZCODE_SIGNING=never, without fetching", async () => {
    const apiKeyId = `never${randomHex(6)}`;
    vi.stubEnv("ZCODE_SIGNING", "never");
    const { gateCalls, handshakeAuth } = mockLadderFetch({});
    const headers = new Headers({ "x-api-key": `${apiKeyId}.sEcret`, "x-client-sig": "stale" });

    await expect(
      applyZcodeSigning(headers, credentialOf(apiKeyId), signingOpts()),
    ).resolves.toEqual({ signed: false, reason: "mode" });
    // Stale signing headers are dropped; identity shaping still ran.
    for (const name of ["x-client-sig", "x-client-ts", "x-client-nonce", "x-client-pow"]) {
      expect(headers.get(name)).toBeNull();
    }
    expect(headers.get("x-app-id")).toBe("zcode");
    expect(gateCalls).toEqual([]);
    expect(handshakeAuth).toEqual([]);
  });

  it("names the rung that left a disabled-gate request unsigned", async () => {
    const apiKeyId = `off${randomHex(6)}`;
    mockLadderFetch({ gate: () => Response.json({ code: 0, data: {} }) });

    await expect(
      applyZcodeSigning(requestHeaders(apiKeyId), credentialOf(apiKeyId), signingOpts()),
    ).resolves.toEqual({ signed: false, reason: "gate-disabled" });
  });

  it("names the rung that left an unreachable-gate request unsigned", async () => {
    const apiKeyId = `down${randomHex(6)}`;
    mockLadderFetch({
      gate: () => {
        throw new Error("gate unreachable");
      },
    });

    await expect(
      applyZcodeSigning(requestHeaders(apiKeyId), credentialOf(apiKeyId), signingOpts()),
    ).resolves.toEqual({ signed: false, reason: "gate-unknown" });
  });

  it("degrades a failed handshake to unsigned and strips the signing headers", async () => {
    const apiKeyId = `sick${randomHex(6)}`;
    mockLadderFetch({ handshake: () => new Response("nope", { status: 500 }) });
    const headers = requestHeaders(apiKeyId);

    await expect(
      applyZcodeSigning(headers, credentialOf(apiKeyId), signingOpts()),
    ).resolves.toEqual({ signed: false, reason: "handshake-failed" });
    expect(headers.get("x-client-sig")).toBeNull();
    expect(headers.get("x-app-id")).toBe("zcode");
  });

  it("signs a project-access token under the accessToken handshake field", async () => {
    const apiKeyId = `tok${randomHex(6)}`;
    const token = makeProjectAccessToken(apiKeyId);
    const keyPair = await makeKeyPair();
    // The token itself is the HKDF input and the handshake credential.
    const privateCipher = await makePrivateCipher(apiKeyId, token, keyPair);
    const { handshakeAuth, handshakeBodies } = mockLadderFetch({
      handshake: () => Response.json({ code: 200, data: { privateCipher } }),
    });
    const credential = parseZcodeCredential(token);
    if (credential === null) throw new Error("project-access token did not parse");
    const headers = new Headers({ "x-api-key": token, "x-session-id": crypto.randomUUID() });

    await expect(applyZcodeSigning(headers, credential, signingOpts())).resolves.toEqual({
      signed: true,
    });
    expect(handshakeAuth).toEqual([token]);
    expect(handshakeBodies[0].accessToken).toBe(token);
    expect(handshakeBodies[0].apiKey).toBeUndefined();
    expect(headers.get("x-client-sig")).toBeTruthy();
  });
});

describe("applyZcodeHeaders", () => {
  it("injects identity headers and preserves body auth", () => {
    const h = new Headers({
      "x-api-key": "id.secret",
      "content-type": "application/json",
      "x-session-id": "not-a-uuid",
    });
    applyZcodeHeaders(h);
    expect(h.get("user-agent")).toMatch(/^ZCode\//);
    expect(h.get("authorization")).toBe("Bearer id.secret");
    expect(h.get("x-app-id")).toBe("zcode");
    expect(h.get("x-client-version")).toBe(ZCODE_APP_VERSION);
    expect(h.get("x-zcode-session-type")).toBe("main");
    // session-id regenerated as UUID when invalid; correlation IDs always fresh.
    expect(h.get("x-session-id")).toMatch(UUID_RE);
    expect(h.get("x-request-id")).not.toBe(h.get("x-query-id"));
    expect(h.get("x-zcode-trace-id")).toBeTruthy();
  });

  it("derives a stable session from the client identity when no session header is sent", () => {
    const session = (fallbackSessionKey: string) => {
      const h = new Headers({ "x-api-key": "id.secret" });
      applyZcodeHeaders(h, { fallbackSessionKey });
      return h.get("x-session-id")!;
    };
    const fromLan = session("192.168.1.9");
    expect(fromLan).toMatch(UUID_RE);
    // Same client identity: same upstream session, no TTL and no randomness.
    expect(session("192.168.1.9")).toBe(fromLan);
    // Different source address: different session.
    expect(session("192.168.1.10")).not.toBe(fromLan);
  });

  it("prefers an inbound session header over the client-identity fallback", () => {
    const inbound = "11111111-2222-4333-8444-555555555555";
    const h = new Headers({
      "x-api-key": "id.secret",
      "x-claude-code-session-id": inbound,
    });
    applyZcodeHeaders(h, { fallbackSessionKey: "192.168.1.9" });
    expect(h.get("x-session-id")).toBe(inbound);
  });
});

/** Mocks only the agent-configs gate endpoint. */
function mockGateFetch(handler: (callCount: number) => Response) {
  const calls: { url: string; method: string; headers: Headers }[] = [];
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input as string;
    if (url === GATE_CONFIG_URL) {
      calls.push({
        url,
        method: init?.method ?? "GET",
        headers: new Headers(init?.headers),
      });
      return handler(calls.length);
    }
    throw new Error(`unexpected fetch to ${url}`);
  });
  return { spy, calls };
}

function gateCredential() {
  const apiKeyId = `gate${randomHex(6)}`;
  return { apiKeyId, secret: "sEcret", credential: `${apiKeyId}.sEcret`, handshakeField: "apiKey" as const };
}

describe("zcodeSigningGate", () => {
  it("sends identity headers without a device id and caches an enabled reply", async () => {
    const credential = gateCredential();
    const { calls } = mockGateFetch(() =>
      Response.json({ code: 0, data: { codingPlanSignature: { enable: true } } }),
    );

    await expect(zcodeSigningGate(credential)).resolves.toBe("enabled");
    expect(calls).toHaveLength(1);
    expect(calls[0].method).toBe("GET");
    expect(calls[0].headers.get("x-api-key")).toBe(credential.credential);
    expect(calls[0].headers.get("user-agent")).toMatch(/^ZCode\//);
    expect(calls[0].headers.get("http-referer")).toBe("https://zcode.z.ai");
    expect(calls[0].headers.get("x-zcode-app-version")).toBeTruthy();
    // The gate request carries no device id.
    expect(calls[0].headers.get("x-device-mid")).toBeNull();
    // Cached: a repeat consult does not re-fetch.
    await expect(zcodeSigningGate(credential)).resolves.toBe("enabled");
    expect(calls).toHaveLength(1);
  });

  it("treats a missing codingPlanSignature key as a cached disabled reply", async () => {
    const credential = gateCredential();
    const { calls } = mockGateFetch(() => Response.json({ code: 0, data: {} }));

    await expect(zcodeSigningGate(credential)).resolves.toBe("disabled");
    await expect(zcodeSigningGate(credential)).resolves.toBe("disabled");
    expect(calls).toHaveLength(1);
  });

  it("reads non-OK replies, non-zero codes and transport errors as uncached unknown", async () => {
    const credential = gateCredential();
    const script: Array<() => Response> = [
      () => new Response("boom", { status: 503 }),
      () => Response.json({ code: 1001, msg: "denied" }),
      () => {
        throw new Error("gate unreachable");
      },
      () => Response.json({ code: 0, data: { codingPlanSignature: { enable: true } } }),
    ];
    const { calls } = mockGateFetch(() => script.shift()!());

    // Every failure reads as unknown and is not cached: each call refetches.
    await expect(zcodeSigningGate(credential)).resolves.toBe("unknown");
    await expect(zcodeSigningGate(credential)).resolves.toBe("unknown");
    await expect(zcodeSigningGate(credential)).resolves.toBe("unknown");
    await expect(zcodeSigningGate(credential)).resolves.toBe("enabled");
    expect(calls).toHaveLength(4);
  });

  it("re-consults the gate once the TTL lapses", async () => {
    const credential = gateCredential();
    const { calls } = mockGateFetch(() =>
      Response.json({ code: 0, data: { codingPlanSignature: { enable: true } } }),
    );

    await zcodeSigningGate(credential);
    const nowSpy = vi
      .spyOn(Date, "now")
      .mockReturnValue(Date.now() + 60 * 60 * 1000 + 1_000);
    await zcodeSigningGate(credential);
    nowSpy.mockRestore();
    expect(calls).toHaveLength(2);
  });
});

describe("zcodeSigningMode", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("maps ZCODE_SIGNING onto the three modes and defaults to auto", () => {
    expect(zcodeSigningMode()).toBe("auto");
    for (const raw of ["always", "force", " ALWAYS "]) {
      vi.stubEnv("ZCODE_SIGNING", raw);
      expect(zcodeSigningMode()).toBe("always");
    }
    for (const raw of ["never", "off", "never "]) {
      vi.stubEnv("ZCODE_SIGNING", raw);
      expect(zcodeSigningMode()).toBe("never");
    }
    for (const raw of ["", "auto", "yes"]) {
      vi.stubEnv("ZCODE_SIGNING", raw);
      expect(zcodeSigningMode()).toBe("auto");
    }
  });
});

describe("extractZcodeVerifyReason", () => {
  it("recognizes VERIFY_* reasons across every observed body field, exactly", () => {
    const bodies: unknown[] = [
      { msg: "VERIFY_SIGNATURE_INVALID" },
      { reason: "VERIFY_APIKEY_EXPIRED" },
      { data: { reason: "VERIFY_SIGNATURE_INVALID" } },
      { error: { reason: "VERIFY_APIKEY_EXPIRED" } },
      { error: { message: "VERIFY_SIGNATURE_INVALID" } },
    ];
    for (const body of bodies) {
      expect(extractZcodeVerifyReason(enc(JSON.stringify(body)))).toMatch(/^VERIFY_/);
    }
    // Case-sensitive, and non-JSON bodies classify as plain 401s.
    expect(
      extractZcodeVerifyReason(enc(JSON.stringify({ msg: "verify_signature_invalid" }))),
    ).toBeNull();
    expect(extractZcodeVerifyReason(enc("not json"))).toBeNull();
  });
});
