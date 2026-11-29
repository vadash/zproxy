/**
 * ZCode request signing (client request signing V4).
 *
 * ZCode's coding-plan gateway (zcode.z.ai/api/v1/ultra/...) requires
 * per-request proof-of-work and Ed25519 signatures computed from a private
 * key obtained via a one-time handshake.
 *
 * Two credential forms, both parseable by the client's own signing code
 * (ZCode 3.15.3 `parseClientSigningCredential`) and accepted here:
 *   - coding-plan API key "<id>.<secret>": handshake body field "apiKey",
 *     HKDF input key material is the secret part;
 *   - project-access token (JWT with header alg=HS256/typ=JWT/sign_type=SIGN
 *     and payload token_use=project_access carrying api_key): handshake body
 *     field "accessToken", HKDF input is the whole token.
 *
 * Scheme (reverse-engineered from ZCode 3.10.2, re-verified against the
 * 3.15.3 bundle and the live handshake endpoint):
 *
 *   Handshake (once per key):
 *     sig  = base64(HMAC-SHA256(k, "get_sign_key\n{id}\n{ts}\n{nonce}"))
 *            where k = HKDF-SHA256(ikm=secret, salt=KDF_SALT, info="getSignKey_hmac")
 *     POST https://api.z.ai/api/paas/c1f3a7e2/v2/client
 *          Authorization: <credential>
 *          {<handshakeField>:<credential>,"nonce":<32 hex>,"sig":<b64>,"ts":<ms>}
 *     -> data.privateCipher = base64(IV[12] || AES-GCM-ciphertext)
 *        AES key  = HKDF-SHA256(ikm=secret, salt=KDF_SALT, info="ed25519_priv")
 *        AAD      = apiKeyId; plaintext = base64(Ed25519 PKCS8 DER)
 *
 *   Per request:
 *     ts    = Date.now() (ms string)
 *     nonce = 16 random bytes hex
 *     pow   = 12 random bytes hex || counter hex (8 chars), first candidate
 *             whose SHA-256(seed || "\n" || candidate) starts with powBits/8
 *             zero bytes; seed = hex(SHA256(id\nzcode\nsessionId\nts))[0:32]
 *     sig   = base64(Ed25519_sign(id\nts\nclientVersion\nsessionId\nnonce))
 *
 * The signed message never covers the request body or path, so body streaming
 * is preserved.
 */

import { keyLabel, zcodeKeyState, zcodeState } from "./zcode-log";
import { applyZcodeHeaders, zcodeIdentityHeaders } from "./zcode-headers";

const KDF_SALT = "WD_CLIENT_SIGN_KDF_SALT";
const HANDSHAKE_ORIGIN = "https://api.z.ai";
const HANDSHAKE_PATH = "/api/paas/c1f3a7e2/v2/client";
const APP_ID = "zcode";
const POW_BITS = 8;
const NONCE_BYTES = 16;
const POW_NONCE_BYTES = 12;
const POW_COUNTER_LIMIT = 0xffffffff;
/** Handshake body field carrying the credential, per credential form. */
type ZcodeHandshakeField = "apiKey" | "accessToken";
/** Re-handshake cadence; the app keeps keys indefinitely but this bounds 401 lock-in. */
const KEY_MAX_AGE_MS = 60 * 60 * 1000;
const HANDSHAKE_TIMEOUT_MS = 10_000;

export class ZcodeSigningError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZcodeSigningError";
  }
}

export interface ZcodeCredential {
  /** Handshake HMAC identity and AES-GCM additional data. */
  apiKeyId: string;
  /** HKDF input key material: the key secret, or the whole project-access token. */
  secret: string;
  /** Credential as the client sends it: "<id>.<secret>", or the raw token. */
  credential: string;
  /** Handshake body field this credential form travels in. */
  handshakeField: ZcodeHandshakeField;
}

/**
 * Header and payload of a three-segment JWT, or null when any segment is not
 * base64url-encoded JSON. base64url decoding mirrors the client's own parser
 * (the `-`/`_` alphabet, no padding added back).
 */
function decodeJwt(
  raw: string,
): { header: Record<string, unknown>; payload: Record<string, unknown> } | null {
  const decode = (segment: string): Record<string, unknown> | null => {
    try {
      const json = new TextDecoder().decode(
        Uint8Array.from(atob(segment.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
          c.charCodeAt(0),
        ),
      );
      const parsed: unknown = JSON.parse(json);
      return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  };
  const parts = raw.split(".");
  if (parts.length !== 3 || !parts[2]) return null;
  const header = decode(parts[0]);
  const payload = decode(parts[1]);
  return header && payload ? { header, payload } : null;
}

/**
 * A project-access token, as the client's `parseClientSigningCredential`
 * accepts it: JWT header alg=HS256/typ=JWT/sign_type=SIGN, payload
 * token_use=project_access with a non-empty api_key. The token itself is the
 * handshake credential and the HKDF input; the api_key only names the key.
 */
function parseProjectAccessToken(raw: string): ZcodeCredential | null {
  const jwt = decodeJwt(raw);
  if (!jwt) return null;
  const { header, payload } = jwt;
  if (header.alg !== "HS256" || header.typ !== "JWT" || header.sign_type !== "SIGN") {
    return null;
  }
  const apiKeyId = typeof payload.api_key === "string" ? payload.api_key.trim() : "";
  if (payload.token_use !== "project_access" || !apiKeyId) return null;
  return { apiKeyId, secret: raw, credential: raw, handshakeField: "accessToken" };
}

/**
 * The credential of an inbound request: a project-access token or a
 * coding-plan key of the form "<id>.<secret>". Anything else is rejected, as
 * neither signing nor the gateway can use it.
 */
export function parseZcodeCredential(apiKey: string): ZcodeCredential | null {
  const raw = apiKey.trim();
  const token = parseProjectAccessToken(raw);
  if (token) return token;
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot !== raw.lastIndexOf(".")) return null;
  const apiKeyId = raw.slice(0, dot).trim();
  const secret = raw.slice(dot + 1).trim();
  if (!apiKeyId || !secret) return null;
  return { apiKeyId, secret, credential: raw, handshakeField: "apiKey" };
}

const textEncoder = new TextEncoder();

/** TextEncoder.encode() is typed against ArrayBufferLike; WebCrypto wants ArrayBuffer-backed views. */
function enc(source: string): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(source) as Uint8Array<ArrayBuffer>;
}

function bytesToHex(bytes: Uint8Array<ArrayBuffer>): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function randomHex(nBytes: number): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(nBytes)));
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

/** Both the handshake HMAC and the per-request Ed25519 signature are base64-encoded. */
async function signToBase64(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<string> {
  return bytesToBase64(new Uint8Array(await crypto.subtle.sign(key.algorithm.name, key, data)));
}

async function hkdfBits(ikm: string, info: string): Promise<Uint8Array<ArrayBuffer>> {
  const base = await crypto.subtle.importKey("raw", enc(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: enc(KDF_SALT),
        info: enc(info),
      },
      base,
      256,
    ),
  );
}

async function createProofOfWork(
  apiKeyId: string,
  sessionId: string,
  ts: string,
): Promise<string> {
  const seedDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc(`${apiKeyId}\n${APP_ID}\n${sessionId}\n${ts}`)),
  );
  const seed = bytesToHex(seedDigest).slice(0, 32);
  const nonce = randomHex(POW_NONCE_BYTES);
  for (let counter = 0; counter <= POW_COUNTER_LIMIT; counter += 1) {
    const candidate = `${nonce}${counter.toString(16).padStart(8, "0")}`;
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", enc(`${seed}\n${candidate}`)),
    );
    let zero = true;
    for (let i = 0; i < Math.floor(POW_BITS / 8); i += 1) {
      if (digest[i] !== 0) {
        zero = false;
        break;
      }
    }
    if (zero) return candidate;
  }
  throw new ZcodeSigningError("Proof of work search exhausted");
}

async function decryptSigningPrivateKey(
  apiKeyId: string,
  apiKeySecret: string,
  privateCipher: string,
): Promise<CryptoKey> {
  const cipherBytes = Uint8Array.from(atob(privateCipher), (c) => c.charCodeAt(0));
  if (cipherBytes.byteLength <= 12 + 128 / 8) {
    throw new ZcodeSigningError("Handshake privateCipher is too short");
  }
  const aesKeyBytes = await hkdfBits(apiKeySecret, "ed25519_priv");
  const aesKey = await crypto.subtle.importKey("raw", aesKeyBytes, "AES-GCM", false, ["decrypt"]);
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: cipherBytes.slice(0, 12),
        additionalData: enc(apiKeyId),
        tagLength: 128,
      },
      aesKey,
      cipherBytes.slice(12),
    ),
  );
  const der = Uint8Array.from(atob(new TextDecoder().decode(plain)), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
}

interface CachedSigningKey {
  key: CryptoKey;
  fetchedAt: number;
}

// Dynamic membership: one in-flight/valid handshake per apiKeyId, evicted on failure/age.
const keyCache = new Map<string, Promise<CachedSigningKey>>();

function fetchSigningKey(credential: ZcodeCredential): Promise<CachedSigningKey> {
  const promise = (async () => {
    const ts = String(Date.now());
    const nonce = randomHex(NONCE_BYTES);
    const hmacKeyBytes = await hkdfBits(credential.secret, "getSignKey_hmac");
    const hmacKey = await crypto.subtle.importKey(
      "raw",
      hmacKeyBytes,
      { hash: "SHA-256", name: "HMAC" },
      false,
      ["sign"],
    );
    const sig = await signToBase64(
      hmacKey,
      enc(`get_sign_key\n${credential.apiKeyId}\n${ts}\n${nonce}`),
    );
    let response: Response;
    try {
      response = await fetch(`${HANDSHAKE_ORIGIN}${HANDSHAKE_PATH}`, {
        method: "POST",
        headers: {
          // The handshake authenticates with the raw credential, no Bearer prefix.
          Authorization: credential.credential,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          [credential.handshakeField]: credential.credential,
          nonce,
          sig,
          ts,
        }),
        signal: AbortSignal.timeout(HANDSHAKE_TIMEOUT_MS),
      });
    } catch (err) {
      // No credential material in `err` — only transport details.
      throw new ZcodeSigningError(`Signing handshake request failed: ${String(err)}`);
    }
    if (response.status !== 200) {
      throw new ZcodeSigningError(`Signing handshake rejected with HTTP ${response.status}`);
    }
    let body: { code?: number; msg?: string; data?: { privateCipher?: unknown } };
    try {
      body = await response.json();
    } catch {
      throw new ZcodeSigningError("Signing handshake returned invalid JSON");
    }
    if (body.code !== 200) {
      throw new ZcodeSigningError(
        `Signing handshake rejected (code ${String(body.code)} ${String(body.msg ?? "")})`,
      );
    }
    const privateCipher = body.data?.privateCipher;
    if (typeof privateCipher !== "string" || !privateCipher) {
      throw new ZcodeSigningError("Signing handshake omitted privateCipher");
    }
    const key = await decryptSigningPrivateKey(
      credential.apiKeyId,
      credential.secret,
      privateCipher,
    );
    return { key, fetchedAt: Date.now() };
  })();
  keyCache.set(credential.apiKeyId, promise);
  promise.catch(() => {
    // Allow a later request to retry a failed handshake.
    if (keyCache.get(credential.apiKeyId) === promise) keyCache.delete(credential.apiKeyId);
  });
  return promise;
}

/**
 * Signs a gateway request in place: sets X-Client-Ts / X-Client-Nonce /
 * X-Client-Pow / X-Client-Sig. Reads the credential from the X-Api-Key header
 * and the session from X-Session-Id (already normalized by applyZcodeHeaders).
 */
export async function signZcodeRequest(
  headers: Headers,
  opts: { now: number; clientVersion: string },
): Promise<void> {
  const apiKey = headers.get("x-api-key")?.trim();
  if (!apiKey) {
    throw new ZcodeSigningError("Zcode profile requires an X-Api-Key header");
  }
  const credential = parseZcodeCredential(apiKey);
  if (!credential) {
    throw new ZcodeSigningError(
      "Zcode credential must be <id>.<secret> (coding-plan API key) or a project-access token",
    );
  }
  const sessionId = headers.get("x-session-id")?.trim();
  if (!sessionId) {
    throw new ZcodeSigningError("Zcode signing requires X-Session-Id");
  }

  let cachedValue = await keyCache.get(credential.apiKeyId)?.catch(() => null);
  if (!cachedValue || cachedValue.fetchedAt < opts.now - KEY_MAX_AGE_MS) {
    cachedValue = await fetchSigningKey(credential);
  }
  const { key } = cachedValue;

  const ts = String(opts.now);
  const nonce = randomHex(NONCE_BYTES);
  const pow = await createProofOfWork(credential.apiKeyId, sessionId, ts);
  const message = `${credential.apiKeyId}\n${ts}\n${opts.clientVersion}\n${sessionId}\n${nonce}`;
  const sig = await signToBase64(key, enc(message));

  headers.set("x-client-ts", ts);
  headers.set("x-client-nonce", nonce);
  headers.set("x-client-pow", pow);
  headers.set("x-client-sig", sig);
}

/**
 * Drops the cached signing key for an apiKeyId. Call when the gateway
 * rejects a request with 401 so the next attempt re-handshakes.
 */
export function evictZcodeSigningKey(apiKeyId: string): void {
  keyCache.delete(apiKeyId);
}

// --- Fail-open signing ladder ---
//
// The real client never fails a user request over signing: a broken handshake
// or rejected signatures all degrade to sending the request unsigned.
// Mirrored here and driven by applyZcodeSigning, which reports which rung it
// landed on so the caller can log it:
//
// 1. Mode (ZCODE_SIGNING=auto|always|never): "never" never signs, "always"
//    signs without consulting the gate, "auto" (default) follows the gate.
// 2. Feature gate (GET zcode.z.ai/api/v1/agent/configs, field
//    data.codingPlanSignature.enable): a well-formed reply is cached per key
//    for GATE_TTL_MS; HTTP errors, code !== 0 and transport failures read as
//    unknown and are never cached, so the next request retries the gate. A
//    missing codingPlanSignature key means disabled. The bundle stopped
//    reading this field in ZCode 3.15 (it signs whenever the provider access
//    mode is a coding plan); the gateway still serves it, and ZCODE_SIGNING
//    covers the day it stops.
// 3. Gate disabled or unknown -> unsigned.
// 4. Handshake failure (transport, timeout, non-200, bad envelope, decrypt)
//    -> unsigned, never an error to the caller.
// 5. Gateway 401 VERIFY_SIGNATURE_INVALID / VERIFY_APIKEY_EXPIRED: evict the
//    signing key, re-handshake, retry once; a second consecutive VERIFY_* 401
//    trips a permanent unsigned bypass for the key (until process restart).
// 6. Any other 401 is a bad credential and stays a hard error.

const GATE_CONFIG_ORIGIN = "https://zcode.z.ai";
const GATE_CONFIG_PATH = "/api/v1/agent/configs";
/** TTL for a well-formed gate reply, enabled or disabled. */
const GATE_TTL_MS = 60 * 60 * 1000;

/** The gate's verdict for one key. */
export type ZcodeGateVerdict = "enabled" | "disabled" | "unknown";

interface GateCacheEntry {
  /** Only a well-formed reply (enabled/disabled) is ever cached. */
  verdict: ZcodeGateVerdict;
  expiresAt: number;
}

const gateCache = new Map<string, GateCacheEntry>();

/**
 * Whether the account still wants signed requests, per the agent-configs
 * feature gate. Well-formed replies are cached per key for GATE_TTL_MS;
 * error replies read as unknown and are not cached.
 */
export async function zcodeSigningGate(credential: ZcodeCredential): Promise<ZcodeGateVerdict> {
  const cached = gateCache.get(credential.apiKeyId);
  if (cached && cached.expiresAt > Date.now()) return cached.verdict;

  const identity = zcodeIdentityHeaders(credential.credential);

  let response: Response;
  try {
    response = await fetch(`${GATE_CONFIG_ORIGIN}${GATE_CONFIG_PATH}`, {
      method: "GET",
      headers: identity,
    });
  } catch {
    return "unknown";
  }
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    return "unknown";
  }
  let payload: { code?: unknown; data?: { codingPlanSignature?: { enable?: unknown } } };
  try {
    payload = await response.json();
  } catch {
    return "unknown";
  }
  if (payload.code !== 0) return "unknown";
  const verdict: ZcodeGateVerdict =
    payload.data?.codingPlanSignature?.enable === true ? "enabled" : "disabled";
  gateCache.set(credential.apiKeyId, { verdict, expiresAt: Date.now() + GATE_TTL_MS });
  return verdict;
}

/** How outbound requests decide whether to sign. */
export type ZcodeSigningMode = "auto" | "always" | "never";

/**
 * ZCODE_SIGNING=always signs without consulting the feature gate (use when
 * the gate is unreachable or its field disappears server-side);
 * ZCODE_SIGNING=never keeps every request unsigned. Anything else is auto.
 */
export function zcodeSigningMode(): ZcodeSigningMode {
  const raw = (process.env.ZCODE_SIGNING ?? "").trim().toLowerCase();
  if (raw === "always" || raw === "force") return "always";
  if (raw === "never" || raw === "off") return "never";
  return "auto";
}

/**
 * Keys whose signed requests the gateway permanently rejects: two consecutive
 * VERIFY_* 401s. Bypassed keys skip the handshake entirely and go unsigned
 * until process restart.
 */
const signingBypasses = new Set<string>();

function isZcodeSigningBypassed(apiKeyId: string): boolean {
  return signingBypasses.has(apiKeyId);
}

/** Consecutive VERIFY_* 401s after which a key is permanently bypassed. */
const VERIFY_BYPASS_THRESHOLD = 2;
const consecutiveVerify401s = new Map<string, number>();

/**
 * Records a VERIFY_* 401 for a key and reports whether its permanent
 * unsigned bypass has tripped (now or on an earlier failure).
 */
export function recordZcodeVerify401(apiKeyId: string): boolean {
  const count = (consecutiveVerify401s.get(apiKeyId) ?? 0) + 1;
  consecutiveVerify401s.set(apiKeyId, count);
  if (count < VERIFY_BYPASS_THRESHOLD) return false;
  if (!signingBypasses.has(apiKeyId)) {
    signingBypasses.add(apiKeyId);
    zcodeState(
      `key ${keyLabel(apiKeyId)}: ${VERIFY_BYPASS_THRESHOLD} consecutive rejected signatures — signing stays off for this key until restart`,
    );
  }
  return true;
}

/** Breaks a key's consecutive-VERIFY_* streak after any other response. */
export function clearZcodeVerify401s(apiKeyId: string): void {
  consecutiveVerify401s.delete(apiKeyId);
}

/** Gateway 401 reasons meaning "signature rejected", not "bad credential". */
const VERIFY_401_REASONS: Record<string, true> = {
  VERIFY_SIGNATURE_INVALID: true,
  VERIFY_APIKEY_EXPIRED: true,
};

/**
 * The VERIFY_* rejection reason carried by a gateway 401 body, if any. The
 * reason has been observed under msg, reason, data.reason, error.reason and
 * error.message, and must match exactly.
 */
export function extractZcodeVerifyReason(body: Uint8Array): string | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return null;
  }
  const payload = (parsed ?? {}) as {
    msg?: unknown;
    reason?: unknown;
    data?: { reason?: unknown } | null;
    error?: { reason?: unknown; message?: unknown } | null;
  };
  for (const value of [
    payload.msg,
    payload.reason,
    payload.data?.reason,
    payload.error?.reason,
    payload.error?.message,
  ]) {
    if (typeof value === "string" && VERIFY_401_REASONS[value]) return value;
  }
  return null;
}

const SIGNED_HEADER_NAMES = [
  "x-client-ts",
  "x-client-nonce",
  "x-client-pow",
  "x-client-sig",
] as const;

/** Removes the request-signing headers, for requests that go out unsigned. */
function stripZcodeSigningHeaders(headers: Headers): void {
  for (const name of SIGNED_HEADER_NAMES) headers.delete(name);
}

/** Why one request went out unsigned. */
export type ZcodeUnsignedReason =
  | "mode"
  | "bypass"
  | "gate-disabled"
  | "gate-unknown"
  | "handshake-failed";

/** What applyZcodeSigning did to one request's headers. */
export type ZcodeSigningOutcome =
  | { signed: true }
  | { signed: false; reason: ZcodeUnsignedReason };

/** State line per unsigned reason; a key's line is logged only when it changes. */
const UNSIGNED_STATE: Record<ZcodeUnsignedReason, string> = {
  mode: "unsigned (ZCODE_SIGNING=never)",
  bypass: "unsigned (signature bypass)",
  "gate-disabled": "unsigned (feature gate disabled)",
  "gate-unknown": "unsigned (feature gate unknown)",
  "handshake-failed": "unsigned (signing failed)",
};

/**
 * Shapes identity headers and applies the fail-open signing ladder for one
 * outbound gateway request (see the ladder notes above): a bypassed key, a
 * disabled/unreachable feature gate, or ZCODE_SIGNING=never leaves the
 * request unsigned, and a failed handshake degrades to unsigned instead of
 * throwing. The outcome names the rung, and the key's signing state is logged
 * once per change.
 */
export async function applyZcodeSigning(
  headers: Headers,
  credential: ZcodeCredential,
  opts: { now: number; clientVersion: string; fallbackSessionKey?: string },
): Promise<ZcodeSigningOutcome> {
  const goUnsigned = (reason: ZcodeUnsignedReason, detail?: string): ZcodeSigningOutcome => {
    stripZcodeSigningHeaders(headers);
    zcodeKeyState(credential.apiKeyId, detail ?? UNSIGNED_STATE[reason]);
    return { signed: false, reason };
  };

  applyZcodeHeaders(headers, { fallbackSessionKey: opts.fallbackSessionKey });
  const mode = zcodeSigningMode();
  if (mode === "never") return goUnsigned("mode");
  if (isZcodeSigningBypassed(credential.apiKeyId)) return goUnsigned("bypass");
  if (mode === "auto") {
    const verdict = await zcodeSigningGate(credential);
    if (verdict !== "enabled") {
      return goUnsigned(verdict === "disabled" ? "gate-disabled" : "gate-unknown");
    }
  }
  try {
    await signZcodeRequest(headers, opts);
  } catch (err) {
    // Handshake failed (transport, timeout, non-200, bad envelope, decrypt):
    // degrade to unsigned rather than failing the request. The reason becomes
    // the state line, so a repeating failure logs once.
    const detail = err instanceof Error ? err.message : String(err);
    return goUnsigned("handshake-failed", `unsigned (signing failed: ${detail})`);
  }
  zcodeKeyState(credential.apiKeyId, "signed");
  return { signed: true };
}
