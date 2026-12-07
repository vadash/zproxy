/**
 * The two model ids this gateway serves, and the DeepSeek peak windows.
 *
 * Peak admission is static UTC policy: no holiday exception, and the Muse
 * model is never peak-limited. Both windows close at their end hour.
 */

export const OPENCODE_DEEPSEEK_MODEL = "deepseek-v4.1-flash";
export const OPENCODE_MUSE_MODEL = "muse-spark-1.3-contributor";

export const OPENCODE_MODEL_IDS = [
  OPENCODE_DEEPSEEK_MODEL,
  OPENCODE_MUSE_MODEL,
] as const;

export type OpencodeModelId = (typeof OPENCODE_MODEL_IDS)[number];

export interface OpencodeModelObject {
  id: OpencodeModelId;
  object: "model";
}

export function isOpencodeModel(model: string): model is OpencodeModelId {
  return (OPENCODE_MODEL_IDS as readonly string[]).includes(model);
}

export function isDeepseekModel(model: string): boolean {
  return model === OPENCODE_DEEPSEEK_MODEL;
}

/** Minimal catalog entries: clients need the exact ids, nothing else. */
export function modelsCatalog(): OpencodeModelObject[] {
  return OPENCODE_MODEL_IDS.map((id) => ({ id, object: "model" as const }));
}

/** UTC hours [start, end) denied for DeepSeek on weekdays. */
const PEAK_WINDOWS_UTC = [
  { start: 1, end: 4 },
  { start: 6, end: 10 },
] as const;

function isWeekday(date: Date): boolean {
  const day = date.getUTCDay();
  return day >= 1 && day <= 5;
}

function windowContaining(date: Date): { endHour: number } | null {
  if (!isWeekday(date)) return null;
  const hour = date.getUTCHours();
  for (const window of PEAK_WINDOWS_UTC) {
    if (hour >= window.start && hour < window.end) return { endHour: window.end };
  }
  return null;
}

export function isPeakHour(now: Date): boolean {
  return windowContaining(now) !== null;
}

/** First instant at which DeepSeek admission opens again. */
export function nextOffPeak(now: Date): Date {
  const current = windowContaining(now);
  if (current !== null) {
    const end = new Date(now);
    end.setUTCHours(current.endHour, 0, 0, 0);
    return end;
  }

  for (let offset = 0; offset <= 7; offset += 1) {
    const day = new Date(now);
    day.setUTCDate(day.getUTCDate() + offset);
    if (!isWeekday(day)) continue;
    for (const window of PEAK_WINDOWS_UTC) {
      const start = new Date(day);
      start.setUTCHours(window.start, 0, 0, 0);
      if (start.getTime() > now.getTime()) return start;
    }
  }

  // A weekday peak always occurs inside eight days; keep the type total.
  const fallback = new Date(now);
  fallback.setUTCDate(fallback.getUTCDate() + 1);
  fallback.setUTCHours(1, 0, 0, 0);
  return fallback;
}
