/**
 * OpenCode allowance polling and admission gates.
 *
 * The gateway refuses generations when either the rolling or weekly meter is
 * at 75 percent, or when the monthly meter is at the ceiling. The ceiling
 * rises as the monthly reset approaches: three points per remaining day,
 * clamped to 50-100. A snapshot older than ten minutes, a failed poll, or a
 * non-ok meter makes quota admission unavailable rather than guessing.
 *
 * DeepSeek also has static weekday peak windows; Muse is never peak-limited.
 * These checks are admission-time only, so in-flight generations continue.
 */

import { createLogger, type Logger } from "./log";
import {
  isDeepseekModel,
  isPeakHour,
  nextOffPeak,
} from "./opencode-models";

const DAY_MS = 24 * 60 * 60 * 1000;
const ROLLING_LIMIT = 75;
const WEEKLY_LIMIT = 75;
const STALE_RETRY_SECONDS = 5;
export const OPENCODE_QUOTA_POLL_MS = 300_000;
export const OPENCODE_QUOTA_STALE_MS = 600_000;
export const OPENCODE_QUOTA_DEBOUNCE_MS = 5_000;
const DEFAULT_USAGE_URL = "https://opencode.ai/inference/go/v1/usage";

export interface OpencodeQuotaMeter {
  status: string;
  percent: number;
  resetsAt: string;
}

export interface OpencodeQuotaSnapshot {
  rolling: OpencodeQuotaMeter;
  weekly: OpencodeQuotaMeter;
  monthly: OpencodeQuotaMeter;
}

export type OpencodeQuotaCode =
  | "peak_hours"
  | "quota_rolling"
  | "quota_weekly"
  | "quota_monthly"
  | "quota_unavailable";

export interface OpencodeQuotaDenial {
  code: OpencodeQuotaCode;
  retryAfterSeconds: number;
  /** Present for time-based denials (peak and quota clear times). */
  resetsAt?: string;
  /** Peak denials carry the reset in the host's local time too. */
  localTime?: string;
}

/** The admission seam: the server reads a denial, the poller refreshes. */
export interface OpencodeQuota {
  check(model: string, now: Date): OpencodeQuotaDenial | null;
  noteCompleted(): void;
}

export interface OpencodeQuotaTimers {
  setTimeout(handler: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  setInterval(handler: () => void, ms: number): unknown;
  clearInterval(handle: unknown): void;
}

export interface OpencodeQuotaOptions {
  apiKey: string;
  usageUrl?: string;
  fetch?: typeof fetch;
  now?: () => number;
  pollIntervalMs?: number;
  completionDebounceMs?: number;
  staleMs?: number;
  timeoutMs?: number;
  timers?: OpencodeQuotaTimers;
  logger?: Logger;
}

export interface OpencodeQuotaPoller extends OpencodeQuota {
  /** One poll required at startup; rejects when it fails. */
  start(): Promise<OpencodeQuotaSnapshot>;
  stop(): void;
  snapshot(): OpencodeQuotaSnapshot | null;
}

/** Startup cannot recover from a bad key, so the script exits on this. */
export class OpencodeQuotaAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OpencodeQuotaAuthError";
  }
}

export function opencodeMonthlyCeiling(daysUntilReset: number): number {
  return Math.min(100, Math.max(50, 100 - 3 * Math.ceil(daysUntilReset)));
}

function unavailable(): OpencodeQuotaDenial {
  return { code: "quota_unavailable", retryAfterSeconds: STALE_RETRY_SECONDS };
}

function parseMeter(value: unknown): OpencodeQuotaMeter | null {
  if (typeof value !== "object" || value === null) return null;
  const meter = value as Record<string, unknown>;
  if (typeof meter.status !== "string") return null;
  if (typeof meter.percent !== "number" || !Number.isFinite(meter.percent)) return null;
  if (typeof meter.resetsAt !== "string" || Number.isNaN(Date.parse(meter.resetsAt))) {
    return null;
  }
  return { status: meter.status, percent: meter.percent, resetsAt: meter.resetsAt };
}

export function parseOpencodeQuotaSnapshot(value: unknown): OpencodeQuotaSnapshot | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  // The usage endpoint documents `{ usage: { rolling, weekly, monthly } }`.
  // Accept a bare meter object too, for tests and older replies.
  const meters =
    typeof record.usage === "object" && record.usage !== null
      ? (record.usage as Record<string, unknown>)
      : record;
  const rolling = parseMeter(meters.rolling);
  const weekly = parseMeter(meters.weekly);
  const monthly = parseMeter(meters.monthly);
  if (rolling === null || weekly === null || monthly === null) return null;
  return { rolling, weekly, monthly };
}

/** First instant the monthly gate clears for the given usage and reset. */
function monthlyClearTime(monthly: OpencodeQuotaMeter, nowMs: number): number {
  const resetMs = Date.parse(monthly.resetsAt);
  const daysNow = Math.ceil((resetMs - nowMs) / DAY_MS);
  for (let days = daysNow; days >= 0; days -= 1) {
    const step = resetMs - days * DAY_MS;
    if (step <= nowMs) continue;
    if (opencodeMonthlyCeiling(days) > monthly.percent) return step;
  }
  return resetMs;
}

interface FailingGate {
  code: OpencodeQuotaCode;
  clearAt: number;
}

/**
 * The first failing gate in evaluation order, but among failing quota gates
 * the one that clears last owns the response, so Retry-After is honest.
 */
export function evaluateOpencodeQuota(
  snapshot: OpencodeQuotaSnapshot | null,
  lastSuccessAt: number | null,
  nowMs: number,
  model: string,
  staleMs: number = OPENCODE_QUOTA_STALE_MS,
): OpencodeQuotaDenial | null {
  const now = new Date(nowMs);
  if (isDeepseekModel(model) && isPeakHour(now)) {
    const reset = nextOffPeak(now);
    return {
      code: "peak_hours",
      retryAfterSeconds: Math.max(1, Math.ceil((reset.getTime() - nowMs) / 1000)),
      resetsAt: reset.toISOString(),
      localTime: reset.toLocaleString(),
    };
  }

  if (
    snapshot === null ||
    lastSuccessAt === null ||
    nowMs - lastSuccessAt > staleMs
  ) {
    return unavailable();
  }

  const meters = [snapshot.rolling, snapshot.weekly, snapshot.monthly];
  if (meters.some((meter) => meter.status !== "ok")) return unavailable();

  const gates: FailingGate[] = [];
  if (snapshot.rolling.percent >= ROLLING_LIMIT) {
    gates.push({ code: "quota_rolling", clearAt: Date.parse(snapshot.rolling.resetsAt) });
  }
  if (snapshot.weekly.percent >= WEEKLY_LIMIT) {
    gates.push({ code: "quota_weekly", clearAt: Date.parse(snapshot.weekly.resetsAt) });
  }
  const ceiling = opencodeMonthlyCeiling((Date.parse(snapshot.monthly.resetsAt) - nowMs) / DAY_MS);
  if (snapshot.monthly.percent >= ceiling) {
    gates.push({ code: "quota_monthly", clearAt: monthlyClearTime(snapshot.monthly, nowMs) });
  }
  if (gates.length === 0) return null;

  // Strict `>` keeps the documented rolling, weekly, monthly tie order.
  let failing = gates[0];
  for (const gate of gates) {
    if (gate.clearAt > failing.clearAt) failing = gate;
  }
  return {
    code: failing.code,
    retryAfterSeconds: Math.max(1, Math.ceil((failing.clearAt - nowMs) / 1000)),
  };
}

function unrefTimer(handle: unknown): void {
  const timer = handle as { unref?: () => void };
  timer.unref?.();
}

function defaultTimers(): OpencodeQuotaTimers {
  return {
    setTimeout(handler, ms) {
      const handle = setTimeout(handler, ms);
      unrefTimer(handle);
      return handle;
    },
    clearTimeout(handle) {
      clearTimeout(handle as NodeJS.Timeout);
    },
    setInterval(handler, ms) {
      const handle = setInterval(handler, ms);
      unrefTimer(handle);
      return handle;
    },
    clearInterval(handle) {
      clearInterval(handle as NodeJS.Timeout);
    },
  };
}

const errText = (err: unknown): string =>
  err instanceof Error && err.message ? err.message : String(err);

export function createOpencodeQuota(options: OpencodeQuotaOptions): OpencodeQuotaPoller {
  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? (() => Date.now());
  const usageUrl = options.usageUrl ?? DEFAULT_USAGE_URL;
  const pollIntervalMs = options.pollIntervalMs ?? OPENCODE_QUOTA_POLL_MS;
  const completionDebounceMs = options.completionDebounceMs ?? OPENCODE_QUOTA_DEBOUNCE_MS;
  const staleMs = options.staleMs ?? OPENCODE_QUOTA_STALE_MS;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const timers = options.timers ?? defaultTimers();
  const logger = options.logger ?? createLogger("opencode", "OPENCODE_LOG");

  let lastSnapshot: OpencodeQuotaSnapshot | null = null;
  let lastSuccessAt: number | null = null;
  let pollInFlight: Promise<OpencodeQuotaSnapshot> | null = null;
  let intervalHandle: unknown;
  let debounceHandle: unknown;
  let stopped = false;
  let staleLogged = false;
  let lastLog = "";

  const logSnapshot = (snapshot: OpencodeQuotaSnapshot): void => {
    const line = `quota rolling ${snapshot.rolling.percent}% weekly ${snapshot.weekly.percent}% monthly ${snapshot.monthly.percent}%`;
    if (line === lastLog) return;
    lastLog = line;
    logger.state(line);
  };

  const fetchSnapshot = async (): Promise<OpencodeQuotaSnapshot> => {
    const response = await fetchImpl(usageUrl, {
      headers: {
        authorization: `Bearer ${options.apiKey}`,
        accept: "application/json",
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status === 401 || response.status === 403) {
      throw new OpencodeQuotaAuthError(`usage request rejected with ${response.status}`);
    }
    if (!response.ok) throw new Error(`usage request failed with ${response.status}`);
    const snapshot = parseOpencodeQuotaSnapshot(await response.json());
    if (snapshot === null) throw new Error("invalid usage snapshot");
    lastSnapshot = snapshot;
    lastSuccessAt = now();
    staleLogged = false;
    logSnapshot(snapshot);
    return snapshot;
  };

  const poll = (): Promise<OpencodeQuotaSnapshot> => {
    if (pollInFlight !== null) return pollInFlight;
    const run = fetchSnapshot();
    pollInFlight = run;
    void run.then(
      () => {
        pollInFlight = null;
      },
      () => {
        pollInFlight = null;
      },
    );
    return run;
  };

  const logFailure = (err: unknown): void => {
    logger.state(`quota check failed: ${errText(err)}`);
  };

  return {
    async start(): Promise<OpencodeQuotaSnapshot> {
      const snapshot = await poll();
      if (!stopped && intervalHandle === undefined) {
        intervalHandle = timers.setInterval(() => {
          void poll().catch(logFailure);
        }, pollIntervalMs);
      }
      return snapshot;
    },

    stop(): void {
      stopped = true;
      if (intervalHandle !== undefined) {
        timers.clearInterval(intervalHandle);
        intervalHandle = undefined;
      }
      if (debounceHandle !== undefined) {
        timers.clearTimeout(debounceHandle);
        debounceHandle = undefined;
      }
    },

    snapshot(): OpencodeQuotaSnapshot | null {
      return lastSnapshot;
    },

    check(model: string, nowDate: Date): OpencodeQuotaDenial | null {
      const nowMs = nowDate.getTime();
      const denial = evaluateOpencodeQuota(
        lastSnapshot,
        lastSuccessAt,
        nowMs,
        model,
        staleMs,
      );
      if (denial?.code === "quota_unavailable" && !staleLogged) {
        staleLogged = true;
        const age = lastSuccessAt === null ? null : nowMs - lastSuccessAt;
        logger.state(
          age !== null && age > staleMs
            ? "quota snapshot stale; generation admission unavailable"
            : "quota unavailable; generation admission refused",
        );
      }
      return denial;
    },

    noteCompleted(): void {
      if (stopped) return;
      if (debounceHandle !== undefined) timers.clearTimeout(debounceHandle);
      debounceHandle = timers.setTimeout(() => {
        debounceHandle = undefined;
        void poll().catch(logFailure);
      }, completionDebounceMs);
    },
  };
}
