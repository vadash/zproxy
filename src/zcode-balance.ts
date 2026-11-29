/**
 * ZCode coding-plan quota polling for the local proxy: fetches the Z.ai
 * monitor usage windows (the coding subscription's 5-hour and weekly quota)
 * and the desktop app's Start Plan balance once at startup and then every 30
 * minutes, printing one console line per poll — but only when a value
 * changed since the previous successful poll.
 */

import { createDecipheriv, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir, platform, userInfo } from "node:os";
import { join } from "node:path";

import { zcodeIdentityHeaders, ZCODE_APP_VERSION } from "./zcode-headers";

/** Z.ai monitor API origin serving the coding-plan usage windows. */
const QUOTA_ORIGIN = "https://api.z.ai";
const QUOTA_LIMIT_PATH = "/api/monitor/usage/quota/limit";
const BALANCE_ORIGIN = "https://zcode.z.ai";
const BALANCE_PATH = "/api/v1/zcode-plan/billing/balance";
/** Poll cadence. */
const BALANCE_POLL_INTERVAL_MS = 30 * 60 * 1000;
const BALANCE_TIMEOUT_MS = 10_000;

/** ZCODE_API_KEY env var holding the coding-plan API key for the quota windows. */
const API_KEY_ENV = "ZCODE_API_KEY";

/** Local state directory of the ZCode desktop app: credential store and device id. */
const ZCODE_APP_STATE_DIR = join(homedir(), ".zcode", "v2");
/** First component of the key-derivation string the desktop app uses for its store. */
const CREDENTIAL_SECRET_PREFIX = "zcode-credential-fallback";

/** monitor limits[] unit values: 3 = 5-hour window, 6 = weekly window. */
const UNIT_5H = 3;
const UNIT_WEEKLY = 6;

/**
 * Both quota sources' credentials: the coding-plan API key for the monitor
 * windows and the desktop app's OAuth identity for the Start Plan balance.
 * An empty part disables its source.
 */
export interface ZcodeBalanceCredential {
  apiKey: string;
  jwt: string;
  deviceMid: string;
}

/** Loose shape of the monitor quota wire envelope; every field is guarded at use. */
interface QuotaLimitReply {
  success?: unknown;
  code?: unknown;
  msg?: unknown;
  data?: { limits?: unknown };
}

interface QuotaLimitEntry {
  unit?: unknown;
  usage?: unknown;
  remaining?: unknown;
  percentage?: unknown;
  nextResetTime?: unknown;
}

/** Loose shapes of the balance wire envelope; every field is guarded at use. */
interface BalanceReply {
  success?: unknown;
  code?: unknown;
  msg?: unknown;
  data?: { balances?: unknown };
}

interface BalanceEntry {
  total_units?: unknown;
  remaining_units?: unknown;
}

/** One subscription usage window as printed: the 5-hour or the weekly one. */
interface ZcodeQuotaWindow {
  unit: number;
  leftPercent: number;
  /** Epoch ms of the next reset; 0 when the reply advertises none. */
  resetEpochMs: number;
}

/** Envelope success: an explicit success flag wins, else a known-good code. */
function envelopeOk(reply: { success?: unknown; code?: unknown }): boolean {
  if (reply.success === false) return false;
  return reply.code === undefined || reply.code === 0 || reply.code === 200;
}

/** Label of a usage window: the required output spells the weekly one "7D quota". */
function quotaWindowLabel(unit: number): string {
  return unit === UNIT_5H ? "5H" : "7D quota";
}

/**
 * The usage windows of a monitor reply: every limits[] entry whose unit is a
 * known window and that advertises its remaining share. The first entry per
 * unit wins; unknown units are skipped.
 */
function parseQuotaWindows(reply: QuotaLimitReply): ZcodeQuotaWindow[] {
  const limits = reply.data?.limits;
  if (!Array.isArray(limits)) return [];
  const byUnit = new Map<number, ZcodeQuotaWindow>();
  for (const raw of limits) {
    const entry = raw as QuotaLimitEntry;
    const unit = entry.unit;
    if (typeof unit !== "number" || (unit !== UNIT_5H && unit !== UNIT_WEEKLY)) continue;
    if (byUnit.has(unit)) continue;
    let left = Number.NaN;
    if (typeof entry.percentage === "number" && Number.isFinite(entry.percentage)) {
      left = 100 - entry.percentage;
    } else if (
      typeof entry.usage === "number" &&
      entry.usage > 0 &&
      typeof entry.remaining === "number" &&
      Number.isFinite(entry.remaining)
    ) {
      left = (entry.remaining / entry.usage) * 100;
    }
    if (!Number.isFinite(left)) continue;
    const resetEpochMs =
      typeof entry.nextResetTime === "number" &&
      Number.isFinite(entry.nextResetTime) &&
      entry.nextResetTime > 0
        ? entry.nextResetTime
        : 0;
    const leftPercent = Math.max(0, Math.min(100, Math.round(left)));
    byUnit.set(unit, { unit, leftPercent, resetEpochMs });
  }
  return [...byUnit.values()].sort((a, b) => a.unit - b.unit);
}

/**
 * The overall Start Plan balance of a balance reply: the remaining share of
 * the sum of every numeric balances[] entry (Z.ai adds bundles there, so the
 * plan can hold several buckets). Entries without both unit fields are
 * skipped; a reply without usable buckets yields null.
 */
function parseStarterPercent(reply: BalanceReply): number | null {
  const balances = reply.data?.balances;
  if (!Array.isArray(balances)) return null;
  let total = 0;
  let remaining = 0;
  for (const raw of balances) {
    const entry = raw as BalanceEntry;
    if (typeof entry.total_units !== "number" || !Number.isFinite(entry.total_units) || entry.total_units <= 0)
      continue;
    if (typeof entry.remaining_units !== "number" || !Number.isFinite(entry.remaining_units)) continue;
    total += entry.total_units;
    remaining += entry.remaining_units;
  }
  if (total <= 0) return null;
  return Math.round((remaining / total) * 100);
}

/** Whether the window set and every percent/reset pair are unchanged. */
function sameWindows(previous: ZcodeQuotaWindow[], current: ZcodeQuotaWindow[]): boolean {
  return (
    previous.length === current.length &&
    current.every((window) => {
      const prev = previous.find((candidate) => candidate.unit === window.unit);
      return (
        prev !== undefined &&
        prev.leftPercent === window.leftPercent &&
        prev.resetEpochMs === window.resetEpochMs
      );
    })
  );
}

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

function hhmmss(now: Date): string {
  return `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/**
 * A reset wall-clock time: HH:MM when it falls on the same local day as
 * `now`, otherwise the day is prefixed ("Sep 17 04:44") so a weekly reset
 * is not mistaken for one later today.
 */
function formatReset(epochMs: number, now: Date): string {
  const at = new Date(epochMs);
  const time = `${pad(at.getHours())}:${pad(at.getMinutes())}`;
  const sameDay =
    at.getFullYear() === now.getFullYear() &&
    at.getMonth() === now.getMonth() &&
    at.getDate() === now.getDate();
  return sameDay ? time : `${MONTHS[at.getMonth()]} ${at.getDate()} ${time}`;
}

/** Message of an error-shaped value; a falsy message falls back to String. */
const errText = (err: unknown) => (err instanceof Error && err.message ? err.message : String(err));

/**
 * Decrypts a desktop-app credential value — `enc:v1:<iv>.<authTag>.<cipher>`
 * with base64url parts and AES-256-GCM — using the given secret or, when
 * omitted, the secret the app derives: the trimmed ZCODE_CREDENTIAL_SECRET
 * env or, machine-bound, `zcode-credential-fallback:<platform>:<homedir>:<username>`
 * (username falls back to "unknown" where os.userInfo fails, mirroring the
 * app bundle). Throws a clear Error on malformed input, a wrong secret, or
 * tampered ciphertext.
 */
export function decryptZcodeCredential(value: string, secret?: string): string {
  const match = /^enc:v1:([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(value);
  if (match === null) throw new Error('credential is not in the "enc:v1:<iv>.<tag>.<cipher>" form');
  let username = "unknown";
  try {
    username = userInfo().username;
  } catch {
    // No usable OS identity; the app mixes in the literal "unknown" then.
  }
  const derived =
    secret ??
    (process.env.ZCODE_CREDENTIAL_SECRET?.trim() ||
      `${CREDENTIAL_SECRET_PREFIX}:${platform()}:${homedir()}:${username}`);
  const key = createHash("sha256").update(derived).digest();
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(match[1], "base64url"));
    decipher.setAuthTag(Buffer.from(match[2], "base64url"));
    return Buffer.concat([
      decipher.update(Buffer.from(match[3], "base64url")),
      decipher.final(),
    ]).toString("utf8");
  } catch (err) {
    throw new Error(`credential decryption failed: ${errText(err)}`);
  }
}

/**
 * The linked desktop app's balance credential: the decrypted `zcodejwttoken`
 * of the credential store plus the `deviceMid` of the telemetry state. Both
 * files are read fresh on every call, so an app re-link is picked up by the
 * next poll. Null when the app is not linked or the store is unreadable or
 * undecryptable — never throws.
 */
function readZcodeAppCredential(): { jwt: string; deviceMid: string } | null {
  try {
    const store = JSON.parse(
      readFileSync(join(ZCODE_APP_STATE_DIR, "credentials.json"), "utf8"),
    ) as { zcodejwttoken?: unknown };
    const state = JSON.parse(
      readFileSync(join(ZCODE_APP_STATE_DIR, "telemetry-state.json"), "utf8"),
    ) as { deviceMid?: unknown };
    const jwt =
      typeof store.zcodejwttoken === "string" ? decryptZcodeCredential(store.zcodejwttoken) : "";
    const { deviceMid } = state;
    if (jwt === "" || typeof deviceMid !== "string" || deviceMid === "") return null;
    return { jwt, deviceMid };
  } catch {
    return null;
  }
}

/**
 * The app-JWT auth headers the balance endpoint shares with the desktop
 * app: the identity preamble with its API-key auth replaced by the app JWT
 * and device id.
 */
function zcodeAppAuthHeaders(jwt: string, deviceMid: string): Headers {
  const headers = zcodeIdentityHeaders(jwt);
  // OAuth + device identity only: replace the API-key auth the identity
  // preamble composed with the app JWT and device id.
  headers.delete("x-api-key");
  headers.delete("authorization");
  headers.set("authorization", `Bearer ${jwt}`);
  headers.set("x-device-mid", deviceMid);
  return headers;
}

/** GETs a URL with the shared 10s timeout, returning the parsed JSON body. */
async function fetchZcodeJson(url: string, headers: Headers): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(url, { method: "GET", headers, signal: AbortSignal.timeout(BALANCE_TIMEOUT_MS) });
  } catch (err) {
    throw new Error(`request failed: ${errText(err)}`);
  }
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new Error(`HTTP ${response.status}`);
  }
  try {
    return await response.json();
  } catch {
    throw new Error("reply was not JSON");
  }
}

/** The subscription's 5-hour and weekly usage windows from the monitor API. */
async function fetchZcodeQuotaWindows(apiKey: string): Promise<ZcodeQuotaWindow[]> {
  const headers = new Headers({ authorization: `Bearer ${apiKey}`, accept: "application/json" });
  const payload = await fetchZcodeJson(`${QUOTA_ORIGIN}${QUOTA_LIMIT_PATH}`, headers);
  if (typeof payload !== "object" || payload === null) throw new Error("unexpected reply envelope");
  const reply = payload as QuotaLimitReply;
  if (!envelopeOk(reply)) {
    throw new Error(
      typeof reply.msg === "string" && reply.msg !== "" ? reply.msg : "unexpected reply envelope",
    );
  }
  return parseQuotaWindows(reply);
}

/** The overall Start Plan balance; null when the reply lists no usable bucket. */
async function fetchZcodeStarterPercent(jwt: string, deviceMid: string): Promise<number | null> {
  const payload = await fetchZcodeJson(
    `${BALANCE_ORIGIN}${BALANCE_PATH}?app_version=${encodeURIComponent(ZCODE_APP_VERSION)}`,
    zcodeAppAuthHeaders(jwt, deviceMid),
  );
  if (typeof payload !== "object" || payload === null) throw new Error("unexpected reply envelope");
  const reply = payload as BalanceReply;
  if (!envelopeOk(reply)) {
    throw new Error(
      typeof reply.msg === "string" && reply.msg !== "" ? reply.msg : "unexpected reply envelope",
    );
  }
  return parseStarterPercent(reply);
}

interface ZcodeBalancePoller {
  /** Runs one check: fetch both quota sources, compare with the previous poll, print. */
  check(): Promise<void>;
}

/**
 * A diff-only status printer over the two quota sources: the first
 * successful check of a source prints its segment, later checks print only
 * when a value changed, with percent-point deltas since the previous
 * successful check. The sources fail independently — a failing or disabled
 * one contributes no segment and no error line of its own; when both fail,
 * one "balance check failed" line prints and the previous snapshot stays in
 * place.
 *
 * Line shape:
 * `[zcode] [HH:MM:SS] 5H NN% until HH:MM, 7D quota NN% until <reset>, starter NN%`
 */
export function createZcodeBalancePoller(credential: ZcodeBalanceCredential): ZcodeBalancePoller {
  let previousWindows: ZcodeQuotaWindow[] | null = null;
  let previousStarter: number | null = null;

  const check = async (): Promise<void> => {
    // Re-read the app store for every poll so a re-link is picked up
    // without a restart; the injected credential is the test fallback when
    // no store exists.
    const app = readZcodeAppCredential();
    const jwt = app?.jwt ?? credential.jwt;
    const deviceMid = app?.deviceMid ?? credential.deviceMid;
    // Both sources are fetched per poll and fail independently; a settled
    // Error marks the failed source without hiding the other one.
    const [windows, starter] = await Promise.all([
      credential.apiKey === ""
        ? Promise.resolve(null)
        : fetchZcodeQuotaWindows(credential.apiKey).catch(
            (error): ZcodeQuotaWindow[] | Error => error,
          ),
      jwt === "" || deviceMid === ""
        ? Promise.resolve(null)
        : fetchZcodeStarterPercent(jwt, deviceMid).catch((error): number | Error => error),
    ]);
    if (windows instanceof Error && starter instanceof Error) {
      console.log(`[zcode] [${hhmmss(new Date())}] balance check failed: ${errText(windows)}`);
      return;
    }
    const now = new Date();
    const currentWindows = windows instanceof Error ? null : windows;
    const currentStarter = starter instanceof Error ? null : starter;
    const windowsChanged =
      currentWindows !== null &&
      (previousWindows === null || !sameWindows(previousWindows, currentWindows));
    const starterChanged =
      currentStarter !== null && (previousStarter === null || previousStarter !== currentStarter);
    const lastWindows = previousWindows;
    const lastStarter = previousStarter;
    if (currentWindows !== null) previousWindows = currentWindows;
    if (currentStarter !== null) previousStarter = currentStarter;
    if (!windowsChanged && !starterChanged) return;

    const segments: string[] = [];
    const deltas: string[] = [];
    if (currentWindows !== null && currentWindows.length > 0) {
      segments.push(
        currentWindows
          .map((window) => {
            const reset =
              window.resetEpochMs > 0 ? ` until ${formatReset(window.resetEpochMs, now)}` : "";
            return `${quotaWindowLabel(window.unit)} ${window.leftPercent}%${reset}`;
          })
          .join(", "),
      );
      if (lastWindows !== null) {
        for (const window of currentWindows) {
          const prev = lastWindows.find((candidate) => candidate.unit === window.unit);
          if (prev === undefined) continue;
          const delta = window.leftPercent - prev.leftPercent;
          if (delta !== 0) deltas.push(`${quotaWindowLabel(window.unit)} ${delta > 0 ? `+${delta}` : delta}%`);
        }
      }
    }
    if (currentStarter !== null) {
      segments.push(`starter ${currentStarter}%`);
      if (lastStarter !== null && currentStarter !== lastStarter) {
        const delta = currentStarter - lastStarter;
        deltas.push(`starter ${delta > 0 ? `+${delta}` : delta}%`);
      }
    }
    let line = segments.join(", ");
    if (deltas.length > 0) line += `. Used since last check: ${deltas.join(", ")}`;
    if (line !== "") console.log(`[zcode] [${hhmmss(now)}] ${line}`);
  };

  return { check };
}

/**
 * Starts polling with the coding-plan API key from ZCODE_API_KEY and the
 * ZCode desktop app's local credential store: one check right away, then
 * every BALANCE_POLL_INTERVAL_MS, re-reading the store for every poll so an
 * app re-link is picked up without a proxy restart. Resolves with the first
 * check; null when neither an API key nor a linked app is found and polling
 * stays off — a link or key added afterwards is picked up at the next proxy
 * start. The timer is unref'd so it never keeps a closing server alive.
 */
export function startZcodeBalancePolling(): Promise<void> | null {
  const apiKey = process.env[API_KEY_ENV]?.trim() ?? "";
  const app = readZcodeAppCredential();
  if (apiKey === "" && app === null) return null;
  const poller = createZcodeBalancePoller({
    apiKey,
    jwt: app?.jwt ?? "",
    deviceMid: app?.deviceMid ?? "",
  });
  const first = poller.check();
  setInterval(() => void poller.check(), BALANCE_POLL_INTERVAL_MS).unref();
  return first;
}
