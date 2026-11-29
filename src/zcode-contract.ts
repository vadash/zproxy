/**
 * Startup contract check for the ZCode CLI bundle.
 *
 * Our signing proxy pins protocol constants (paths, field names, HKDF/HMAC
 * material identifiers) that are embedded in the installed ZCode desktop
 * app's bundled CLI. ZCode auto-updates can silently change them and break
 * signing. Before the proxy listens, every pinned constant is grepped in the
 * bundle (one utf8 read, one String.includes per constant); any missing
 * constant aborts startup with a per-constant alert unless --ignore-contract
 * / ZCODE_IGNORE_CONTRACT=1 is given. A missing bundle is not an error: the
 * check is skipped with one warning line and the proxy starts.
 */

import { existsSync, readFileSync } from "node:fs";

/** Default location of the bundled CLI inside the Windows desktop install. */
const ZCODE_BUNDLE_FALLBACK =
  `${process.env.LOCALAPPDATA ?? ""}\\Programs\\ZCode\\resources\\glm\\zcode.cjs`;

/** A protocol constant our signing depends on, and where it is used. */
export interface PinnedConstant {
  /** Exact string that must appear in the bundle. */
  value: string;
  /** What the proxy uses it for (shown in the failure alert). */
  purpose: string;
}

/**
 * PoW difficulty (8 bits) and nonce lengths are also pinned but appear as
 * bare numbers in the minified bundle, so they cannot be grepped reliably
 * and are deliberately not checked here.
 *
 * Gone since 3.15: the bundle used to read data.codingPlanSignature.enable
 * from GET /api/v1/agent/configs, and pinning that name caught a rename of
 * the gate field. The 3.15 bundle no longer reads the field (it signs
 * whenever the provider access mode is a coding plan), so the string is
 * absent from it and cannot be pinned. The gateway still serves the field and
 * the proxy keeps consulting it (see zcode-signing); ZCODE_SIGNING=always
 * covers the day the gateway drops it too.
 */
export const ZCODE_PINNED_CONSTANTS: readonly PinnedConstant[] = [
  { value: "WD_CLIENT_SIGN_KDF_SALT", purpose: "HKDF salt" },
  { value: "getSignKey_hmac", purpose: "HKDF info, HMAC key" },
  { value: "ed25519_priv", purpose: "HKDF info, private key" },
  { value: "get_sign_key", purpose: "HMAC message template" },
  { value: "/api/paas/c1f3a7e2/v2/client", purpose: "handshake path" },
  { value: "accessToken", purpose: "handshake field, project-access token" },
  { value: "project_access", purpose: "project-access token claim" },
  { value: "VERIFY_SIGNATURE_INVALID", purpose: "retryable 401 reason" },
  { value: "VERIFY_APIKEY_EXPIRED", purpose: "retryable 401 reason" },
  { value: "/api/v1/agent/configs", purpose: "feature gate path" },
  { value: "/api/v1/zcode-plan/billing/balance", purpose: "balance endpoint" },
  { value: "/api/v1/zcode-plan/billing/current", purpose: "billing usage endpoint" },
  // Since app 3.12.3 the wire suffix (/v1/messages, /chat/completions) is
  // appended by the SDK at request time; the bundle pins only the bases.
  { value: "/api/v1/zcode-plan/anthropic", purpose: "zcode-plan anthropic base URL" },
  { value: "/api/v1/zcode-plan", purpose: "zcode-plan openai base URL" },
  { value: "X-Client-Pow", purpose: "signing header name" },
  { value: "X-Session-Id", purpose: "signing header name" },
];

export interface ContractCheck {
  /** True when the bundle file is absent — check skipped, proxy still starts. */
  skipped: boolean;
  /** Pinned constants not found in the bundle (empty unless it ran and failed). */
  missing: PinnedConstant[];
}

/** Bundle path: ZCODE_BUNDLE_PATH override, else the desktop-app default. */
export function resolveZcodeBundlePath(): string {
  return process.env.ZCODE_BUNDLE_PATH ?? ZCODE_BUNDLE_FALLBACK;
}

/** Pinned constants absent from the given bundle content. */
export function missingConstants(content: string): PinnedConstant[] {
  return ZCODE_PINNED_CONSTANTS.filter((c) => !content.includes(c.value));
}

/** Reads the installed bundle and checks it against the pinned constants. */
export function checkZcodeContract(bundlePath = resolveZcodeBundlePath()): ContractCheck {
  if (!existsSync(bundlePath)) return { skipped: true, missing: [] };
  let content: string;
  try {
    content = readFileSync(bundlePath, "utf8");
  } catch {
    // Unreadable bundle (locked by an in-progress update, permissions, ...):
    // the check is advisory, so skip it the same way as a missing file.
    return { skipped: true, missing: [] };
  }
  return { skipped: false, missing: missingConstants(content) };
}

export interface ProxyArgs {
  /** Raw `IP:PORT` argument, if one was given (validated by {@link parseBindTarget}). */
  bindArg: string | undefined;
  /** --ignore-contract flag or ZCODE_IGNORE_CONTRACT=1. */
  ignoreContract: boolean;
}

/** Parses `npm run zcode [--ignore-contract] IP:PORT` (flag anywhere). */
export function parseProxyArgs(argv: readonly string[]): ProxyArgs {
  return {
    bindArg: argv.find((arg) => arg !== "--ignore-contract"),
    ignoreContract:
      argv.includes("--ignore-contract") || process.env.ZCODE_IGNORE_CONTRACT === "1",
  };
}

export interface BindTarget {
  /** Bind address: `0.0.0.0`, `127.0.0.1`, a LAN address, or an IPv6 literal. */
  host: string;
  port: number;
}

/**
 * Splits an `IP:PORT` bind argument. The port is the last colon-separated
 * segment, so bracketed IPv6 literals work (`[::]:8787`). Returns null when
 * the host is empty or the port is not an integer in 1-65535.
 */
export function parseBindTarget(value: string): BindTarget | null {
  const sep = value.lastIndexOf(":");
  if (sep <= 0 || sep === value.length - 1) return null;
  const rawHost = value.slice(0, sep);
  const port = Number(value.slice(sep + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const host = rawHost.startsWith("[") && rawHost.endsWith("]")
    ? rawHost.slice(1, -1)
    : rawHost;
  return host ? { host, port } : null;
}

/**
 * Runs the startup contract check and enforces its outcome: silent on pass,
 * one warning line on a missing bundle, exit(1) with a per-constant alert on
 * mismatch — unless ignore is set, which keeps the warnings but continues.
 */
export function enforceZcodeContract(ignoreContract: boolean): ContractCheck {
  const bundlePath = resolveZcodeBundlePath();
  const result = checkZcodeContract(bundlePath);
  if (result.skipped) {
    console.error(
      `[zcode] contract check skipped: bundle not found at ${bundlePath} (set ZCODE_BUNDLE_PATH to override)`,
    );
    return result;
  }
  if (result.missing.length === 0) return result;

  console.error("[zcode] CONTRACT CHECK FAILED — ZCode bundle protocol changed:");
  for (const { value, purpose } of result.missing) {
    console.error(`[zcode]   missing "${value}"  (${purpose})`);
  }
  if (ignoreContract) {
    console.error("[zcode] starting anyway: --ignore-contract / ZCODE_IGNORE_CONTRACT=1 set");
    return result;
  }
  console.error("[zcode] Starting anyway requires --ignore-contract / ZCODE_IGNORE_CONTRACT=1");
  process.exit(1);
}
