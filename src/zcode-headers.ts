/**
 * ZCode app-identity header shaping for the coding-plan gateway
 * (zcode.z.ai/api/v1/ultra/...). Replaces the harness's visible
 * identity wholesale: the gateway expects ZCode desktop-client headers,
 * not SDK defaults.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { arch, platform, release } from "node:os";
import { isUuid } from "./uuid";

const ZCODE_FALLBACK_VERSION = "3.15.3";

/**
 * App version read from the local ZCode install's exe, once at module load
 * (proxy start). Falls back to the pinned known-good version if the exe is
 * missing or unreadable.
 */
function readInstalledAppVersion(): string {
  const exe = process.env.ZCODE_EXE_PATH ??
    `${process.env.LOCALAPPDATA ?? ""}\\Programs\\ZCode\\ZCode.exe`;
  try {
    // ProductVersion is 4-part (3.10.2.6414); the gateway gets major.minor.patch.
    const full = execFileSync(
      "powershell.exe",
      ["-NoProfile", "-Command", `(Get-Item -LiteralPath '${exe}').VersionInfo.ProductVersion`],
      { encoding: "utf8", timeout: 10_000, stdio: ["ignore", "pipe", "ignore"] },
    ).trim();
    return full.split(".").slice(0, 3).join(".") || ZCODE_FALLBACK_VERSION;
  } catch {
    return ZCODE_FALLBACK_VERSION;
  }
}

export const ZCODE_APP_VERSION = readInstalledAppVersion();
const ZCODE_USER_AGENT = `ZCode/${ZCODE_APP_VERSION} ai-sdk/provider-utils/4.0.27 runtime/node.js/${process.versions.node}`;

const OS_CATEGORY: Record<string, string> = {
  win32: "windows",
  darwin: "macos",
  linux: "linux",
};

export const ZCODE_SET_HEADERS: Record<string, string> = {
  "user-agent": ZCODE_USER_AGENT,
  "http-referer": "https://zcode.z.ai",
  "x-app-id": "zcode",
  "x-client-version": ZCODE_APP_VERSION,
  "x-client-language": "en-US",
  "x-client-timezone": "UTC",
  "x-os-category": OS_CATEGORY[platform()] ?? platform(),
  "x-os-version": release(),
  "x-platform": `${platform()}-${arch()}`,
  "x-release-channel": "production",
  "x-title": "Z Code@electron",
  "x-zcode-agent": "glm",
  "x-zcode-app-version": ZCODE_APP_VERSION,
  "x-zcode-session-type": "main",
};

/**
 * Stable UUIDs for inbound session values that are not UUIDs themselves:
 * value → UUID, so a client sending "my-session-1" keeps one upstream
 * session. Bounded by clearing at 1000 entries — adversarial values cannot
 * grow it without limit, and a clear only rotates every live session once.
 */
const DERIVED_SESSION_IDS = new Map<string, string>();

function stableSessionId(value: string): string {
  let id = DERIVED_SESSION_IDS.get(value);
  if (id === undefined) {
    id = crypto.randomUUID();
    if (DERIVED_SESSION_IDS.size >= 1000) DERIVED_SESSION_IDS.clear();
    DERIVED_SESSION_IDS.set(value, id);
  }
  return id;
}

/**
 * A session UUID that depends only on its input: the same client identity
 * always yields the same upstream session, across reconnects and proxy
 * restarts. Used when a caller sends no session header and its transport
 * identity is known (source address plus credential).
 */
function deterministicSessionId(value: string): string {
  const digest = createHash("sha256").update(`zcode-client-session\n${value}`).digest();
  // Shape it as a version-4 UUID so the signing guard accepts it.
  digest[6] = (digest[6] & 0x0f) | 0x40;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Idle TTL after which a sticky per-key session rotates. */
function stickySessionTtlMs(): number {
  const raw = Number(process.env.ZCODE_SESSION_TTL_MS);
  // 0 is honored (every request rotates); unset or garbage falls back to 2h.
  return Number.isFinite(raw) && raw >= 0 ? raw : 2 * 60 * 60 * 1000;
}

/**
 * Sticky per-credential sessions for clients that send no session header.
 * Single-user proxy: the handful of real credentials keeps this map tiny by
 * construction, so it is deliberately left unbounded.
 */
const STICKY_SESSIONS = new Map<string, { sessionId: string; lastUsed: number }>();

function stickySessionId(apiKey: string | null): string {
  const key = apiKey ?? "";
  const now = Date.now();
  const entry = STICKY_SESSIONS.get(key);
  if (entry && now - entry.lastUsed < stickySessionTtlMs()) {
    entry.lastUsed = now;
    return entry.sessionId;
  }
  const sessionId = crypto.randomUUID();
  STICKY_SESSIONS.set(key, { sessionId, lastUsed: now });
  return sessionId;
}

/**
 * Session affinity: x-session-id is derived from inbound session identity so
 * one client session keeps one upstream session. Priority:
 *
 * 1. The first inbound header whose name contains "session" wins — OMP sends
 *    `X-Claude-Code-Session-Id`, Claude Code the same. A UUID value is kept
 *    verbatim, anything else maps to a stable UUID.
 * 2. With no such header and a known client identity (source address plus
 *    credential), the id is deterministic: the same client always gets the
 *    same upstream session, across reconnects and proxy restarts. This is
 *    what a header-less chat client such as SillyTavern gets; its ephemeral
 *    TCP source port is useless as an identity (undici reopens pooled
 *    connections), so the address is used instead.
 * 3. Otherwise the session sticks to x-api-key for the idle TTL.
 *
 * Must run before the identity rewrite below — x-zcode-session-type contains
 * "session" and must not be mistaken for inbound identity — and every
 * session-named inbound header is then dropped except x-session-id itself,
 * because upstream identity is replaced wholesale.
 */
function applySessionAffinity(h: Headers, fallbackSessionKey?: string): void {
  const sessionNames: string[] = [];
  let inbound: string | null = null;
  for (const [name, value] of h.entries()) {
    if (!name.includes("session")) continue;
    sessionNames.push(name);
    if (inbound === null && value) inbound = value;
  }
  const apiKey = h.get("x-api-key");
  h.set(
    "x-session-id",
    inbound !== null
      ? isUuid(inbound)
        ? inbound
        : stableSessionId(inbound)
      : fallbackSessionKey
        ? deterministicSessionId(`${fallbackSessionKey}\n${apiKey ?? ""}`)
        : stickySessionId(apiKey),
  );
  for (const name of sessionNames) {
    if (name !== "x-session-id") h.delete(name);
  }
}

/**
 * Rewrites a request's identity headers for the ZCode gateway, in order:
 * session affinity from inbound session headers (or a deterministic
 * client-identity session, or a sticky per-key session), static client
 * headers, Bearer auth from x-api-key, then identity repair (session UUID
 * guard, fresh correlation IDs, Anthropic protocol defaults).
 *
 * `fallbackSessionKey` names the client when no session header is present;
 * the proxy passes the transport source address. Without it the session
 * sticks to the API key for the idle TTL.
 */
export function applyZcodeHeaders(
  h: Headers,
  opts: { fallbackSessionKey?: string } = {},
): void {
  // Session identity first: consumes the inbound session headers before the
  // rewrite below replaces identity wholesale.
  applySessionAffinity(h, opts.fallbackSessionKey);

  for (const [name, value] of Object.entries(ZCODE_SET_HEADERS)) h.set(name, value);

  const apiKey = h.get("x-api-key");
  if (apiKey) h.set("authorization", `Bearer ${apiKey}`);

  // Signing binds X-Session-Id, so it must exist and be a UUID. Final guard —
  // applySessionAffinity above normally sets it from inbound identity.
  if (!isUuid(h.get("x-session-id"))) h.set("x-session-id", crypto.randomUUID());
  // Per-request correlation IDs are always regenerated.
  h.set("x-request-id", crypto.randomUUID());
  h.set("x-query-id", crypto.randomUUID());
  h.set("x-zcode-trace-id", crypto.randomUUID());
  // Never invent anthropic-beta, and never forward an inbound one: the
  // gateway routes on it, and any beta header made every glm-5.4 request
  // answer 529 overloaded_error (code 1305) on 2026-11-23, while the same
  // request without it returned 200. SillyTavern sends
  // `output-128k-2025-02-19,context-1m-2025-08-07` on every turn; the server
  // drops that header before shaping, so none reaches here from a harness.
  // The Anthropic SDK normally sends this; fill only when missing.
  if (!h.has("anthropic-version")) h.set("anthropic-version", "2023-06-01");
}

/**
 * Identity preamble for out-of-band gateway GETs: x-api-key set to the
 * composed credential, then shaped by applyZcodeHeaders like any proxied
 * request.
 */
export function zcodeIdentityHeaders(apiKey: string): Headers {
  const h = new Headers({ "x-api-key": apiKey });
  applyZcodeHeaders(h);
  return h;
}
