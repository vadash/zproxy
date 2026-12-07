/**
 * Client session identity for the OpenCode gateway.
 *
 * The upstream keys its allowance buckets by the session header we send.
 * Clients identify themselves in three ways, in precedence order: the
 * explicit x-opencode-session header, any session-named header, or a single
 * custom header whose value is a UUID. The raw value never leaves this
 * process; upstream sees a stable opaque id derived from it.
 */

import { createHash } from "node:crypto";
import type http from "node:http";
import { isUuid } from "./uuid";

export type SessionExtraction =
  | { ok: true; raw: string; mapped: string }
  | { ok: false; code: "missing_session" | "ambiguous_session" };

/** Headers that never carry client session identity. */
const EXCLUDED_HEADERS: Record<string, true> = {
  authorization: true,
  "content-type": true,
  accept: true,
  "user-agent": true,
  host: true,
  connection: true,
  "content-length": true,
  "accept-encoding": true,
  "x-request-id": true,
  "x-trace-id": true,
  traceparent: true,
  "idempotency-key": true,
};

const SESSION_HEADER = "x-opencode-session";
const MAP_PREFIX = "zproxy/opencode/session/v1\0";

function headerValue(
  headers: http.IncomingHttpHeaders,
  name: string,
): string | null {
  const value = headers[name];
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.length > 0) return value.join(", ");
  return null;
}

/** Deterministic opaque id: stable across restarts and bind addresses. */
export function mapOpencodeSession(raw: string): string {
  const digest = createHash("sha256")
    .update(Buffer.concat([Buffer.from(MAP_PREFIX, "utf8"), Buffer.from(raw, "utf8")]))
    .digest("hex");
  return `ses_${digest.slice(0, 24)}`;
}

/** Logs carry a short prefix of the mapped id, never the raw client value. */
export function sessionLogLabel(mapped: string): string {
  return mapped.slice(0, 16);
}

function found(raw: string): SessionExtraction {
  const value = raw.trim();
  return { ok: true, raw: value, mapped: mapOpencodeSession(value) };
}

export function extractOpencodeSession(
  headers: http.IncomingHttpHeaders,
): SessionExtraction {
  const explicit = headerValue(headers, SESSION_HEADER);
  if (explicit !== null && explicit.trim() !== "") return found(explicit);

  const sessionNames = Object.keys(headers)
    .filter((name) => name.toLowerCase().includes("session"))
    .sort((a, b) => {
      const left = a.toLowerCase();
      const right = b.toLowerCase();
      return left < right ? -1 : left > right ? 1 : 0;
    });
  for (const name of sessionNames) {
    const value = headerValue(headers, name);
    if (value !== null && value.trim() !== "") return found(value);
  }

  const uuidCandidates: string[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (EXCLUDED_HEADERS[name.toLowerCase()]) continue;
    if (typeof value !== "string") continue;
    if (isUuid(value.trim())) uuidCandidates.push(value.trim());
  }
  if (uuidCandidates.length === 1) return found(uuidCandidates[0]);
  if (uuidCandidates.length > 1) return { ok: false, code: "ambiguous_session" };
  return { ok: false, code: "missing_session" };
}
