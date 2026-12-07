/**
 * Generic prefix logger on stderr, so a harness that reads the proxy's
 * stdout stays clean.
 *
 * Levels, read per call from the provider's env var:
 *   off    "off" | "0" | "silent"  — silence everything, including failures
 *   state  (default)               — state transitions and failures
 *   debug  "debug" | "1" | "all"   — state plus per-request detail
 */

export type LogLevel = "off" | "state" | "debug";

export function parseLogLevel(raw: string | undefined): LogLevel {
  const value = (raw ?? "").trim().toLowerCase();
  if (value === "off" || value === "0" || value === "silent") return "off";
  if (value === "debug" || value === "1" || value === "all") return "debug";
  return "state";
}

export interface Logger {
  /** Current level, so callers can skip work a disabled logger would drop. */
  level(): LogLevel;
  state(message: string): void;
  debug(message: string): void;
}

export function createLogger(prefix: string, envVar: string): Logger {
  const level = (): LogLevel => parseLogLevel(process.env[envVar]);

  const emit = (message: string): void => {
    const now = new Date();
    const time = [now.getHours(), now.getMinutes(), now.getSeconds()]
      .map((part) => String(part).padStart(2, "0"))
      .join(":");
    console.error(`[${prefix}] [${time}] ${message}`);
  };

  return {
    level,
    state(message: string): void {
      if (level() !== "off") emit(message);
    },
    debug(message: string): void {
      if (level() === "debug") emit(message);
    },
  };
}
