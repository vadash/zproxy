/**
 * Shared handshake/crypto scaffolding for the zcode test suites.
 * Test-only helper: imports nothing from src/zcode-*.
 */

export const HANDSHAKE_URL = "https://api.z.ai/api/paas/c1f3a7e2/v2/client";
export const GATE_CONFIG_URL = "https://zcode.z.ai/api/v1/agent/configs";

export const enc = (s: string): Uint8Array<ArrayBuffer> =>
  new TextEncoder().encode(s) as Uint8Array<ArrayBuffer>;

export function randomHex(nBytes: number): string {
  return [...crypto.getRandomValues(new Uint8Array(nBytes))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function hkdfBits(ikm: string, info: string): Promise<Uint8Array<ArrayBuffer>> {
  const base = await crypto.subtle.importKey("raw", enc(ikm), "HKDF", false, [
    "deriveBits",
  ]);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: enc("WD_CLIENT_SIGN_KDF_SALT"),
        info: enc(info),
      },
      base,
      256,
    ),
  );
}

export function toBase64Sync(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

/** base64url of a JSON value, the encoding JWT segments use. */
export function jwtSegment(value: unknown): string {
  return toBase64Sync(enc(JSON.stringify(value)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** A project-access token in the form the ZCode CLI accepts, signature stub included. */
export function makeProjectAccessToken(
  apiKey: string,
  overrides: { header?: Record<string, unknown>; payload?: Record<string, unknown> } = {},
): string {
  const header = overrides.header ?? { alg: "HS256", typ: "JWT", sign_type: "SIGN" };
  const payload = overrides.payload ?? { token_use: "project_access", api_key: apiKey };
  return [jwtSegment(header), jwtSegment(payload), "stub-signature"].join(".");
}

/** Fresh Ed25519 key pair, the algorithm the handshake serves. */
export async function makeKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
}

/** Builds a handshake privateCipher the same way the real endpoint does. */
export async function makePrivateCipher(
  apiKeyId: string,
  apiKeySecret: string,
  keyPair: CryptoKeyPair,
): Promise<string> {
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
  const pkcs8B64 = toBase64Sync(pkcs8);
  const aesKeyBytes = await hkdfBits(apiKeySecret, "ed25519_priv");
  const aesKey = await crypto.subtle.importKey("raw", aesKeyBytes, "AES-GCM", false, [
    "encrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc(apiKeyId), tagLength: 128 },
      aesKey,
      enc(pkcs8B64),
    ),
  );
  const combined = new Uint8Array(iv.length + cipher.length);
  combined.set(iv);
  combined.set(cipher, iv.length);
  return toBase64Sync(combined);
}
