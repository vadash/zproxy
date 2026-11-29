/**
 * Diagnostic logging for the local ZCode proxy, on stderr so a harness that
 * reads the proxy's stdout stays clean.
 *
 * Levels, from ZCODE_LOG (read per call, so tests and a late env change see it):
 *   off    "off" | "0" | "silent"  — silence everything, including failures
 *   state  (default)               — signing state transitions and failures
 *   debug  "debug" | "1" | "all"   — state plus one line per proxied request
 *
 * Timestamps reuse the balance poller's "[HH:MM:SS]" shape.
 */

type ZcodeLogLevel = "off" | "state" | "debug";

function logLevel(): ZcodeLogLevel {
  const raw = (process.env.ZCODE_LOG ?? "").trim().toLowerCase();
  if (raw === "off" || raw === "0" || raw === "silent") return "off";
  if (raw === "debug" || raw === "1" || raw === "all") return "debug";
  return "state";
}

function emit(message: string): void {
  const now = new Date();
  const time = [now.getHours(), now.getMinutes(), now.getSeconds()]
    .map((part) => String(part).padStart(2, "0"))
    .join(":");
  console.error(`[zcode] [${time}] ${message}`);
}

/** A signing state transition or failure; the default level. */
export function zcodeState(message: string): void {
  if (logLevel() !== "off") emit(message);
}

/** Per-request detail; only with ZCODE_LOG=debug. */
export function zcodeDebug(message: string): void {
  if (logLevel() === "debug") emit(message);
}

/** Last state line per credential: unchanged states are not repeated. */
const lastKeyStates = new Map<string, string>();

/**
 * Logs one credential's signing state, but only when it differs from the last
 * state logged for that credential — so a steady state stays quiet while a
 * degradation and its recovery are both visible.
 */
export function zcodeKeyState(apiKeyId: string, state: string): void {
  if (logLevel() === "off") return;
  if (lastKeyStates.get(apiKeyId) === state) return;
  lastKeyStates.set(apiKeyId, state);
  emit(`key ${keyLabel(apiKeyId)}: ${state}`);
}

/** Short credential label for logs: enough to tell keys apart, not to use one. */
export function keyLabel(apiKeyId: string): string {
  return apiKeyId.length > 8 ? `${apiKeyId.slice(0, 8)}…` : apiKeyId;
}
