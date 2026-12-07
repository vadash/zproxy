/**
 * OpenCode Go provider.
 *
 * One listener serves the OpenAI-compatible chat route plus a minimal model
 * catalog. Unlike ZCode, the client key and the upstream key are distinct:
 * clients authenticate with ZPROXY_KEY, while the server-held
 * OPENCODE_API_KEY is the only credential sent to opencode.ai.
 *
 * Gate order is source, auth, path/method, session, body/model/stream, peak,
 * quota, admission, upstream. Session extraction runs before the body so a
 * request without identity is refused without reading it.
 */

import { timingSafeEqual } from "node:crypto";
import http from "node:http";
import { Readable, pipeline } from "node:stream";
import type { ReadableStream as NodeWebReadableStream } from "node:stream/web";
import { createAdmissionLimiter, type AdmissionLimiter } from "./admission";
import { createLogger, type Logger } from "./log";
import {
  isOpencodeModel,
  modelsCatalog,
  type OpencodeModelId,
} from "./opencode-models";
import type { OpencodeQuota, OpencodeQuotaCode, OpencodeQuotaDenial } from "./opencode-quota";
import { extractOpencodeSession, sessionLogLabel } from "./opencode-session";
import { createProviderServer, type Provider } from "./provider";
import { normalizeSourceAddress, type SourceAllowList } from "./source-allowlist";

const CHAT_PATH = "/v1/chat/completions";
const MODELS_PATH = "/v1/models";
const DEFAULT_UPSTREAM_BASE = "https://opencode.ai/inference/go";
const DEFAULT_MAX_BODY_BYTES = 32 * 1024 * 1024;
const UPSTREAM_CHAT_PATH = "/openai/v1/chat/completions";

export interface OpencodeProviderOptions {
  /** Client-facing key, required as `Authorization: Bearer <clientKey>`. */
  clientKey: string;
  /** Server-held opencode.ai key; never accepted from the client. */
  apiKey: string;
  userAgent: string;
  allowList: SourceAllowList;
  quota: OpencodeQuota;
  upstreamBase?: string;
  fetch?: typeof fetch;
  now?: () => number;
  maxBodyBytes?: number;
  logger?: Logger;
  /** Test seam: replaces socket.remoteAddress for allowlist and admission. */
  sourceAddress?: (req: http.IncomingMessage) => string | null;
}

type OpencodeErrorCode =
  | "source_not_allowed"
  | "unauthorized"
  | "not_found"
  | "method_not_allowed"
  | "body_too_large"
  | "invalid_json"
  | "model_required"
  | "stream_required"
  | "missing_session"
  | "ambiguous_session"
  | "model_not_found"
  | "peak_hours"
  | "quota_rolling"
  | "quota_weekly"
  | "quota_monthly"
  | "quota_unavailable"
  | "concurrency_limit"
  | "upstream_connect_failed"
  | "upstream_auth_failed"
  | "internal_error";

const QUOTA_MESSAGES: Record<OpencodeQuotaCode, string> = {
  peak_hours: "DeepSeek is unavailable during peak hours",
  quota_rolling: "rolling usage limit reached",
  quota_weekly: "weekly usage limit reached",
  quota_monthly: "monthly usage limit reached",
  quota_unavailable: "usage quota is temporarily unavailable",
};

function errorType(status: number): string {
  if (status === 401) return "authentication_error";
  if (status === 403) return "permission_error";
  if (status === 409) return "conflict_error";
  if (status === 429) return "rate_limit_error";
  if (status >= 500) return "api_error";
  return "invalid_request_error";
}

function sendError(
  res: http.ServerResponse,
  status: number,
  code: OpencodeErrorCode,
  message: string,
  extra: Record<string, unknown> = {},
  headers: http.OutgoingHttpHeaders = {},
): void {
  if (res.destroyed) return;
  if (res.headersSent) {
    res.destroy();
    return;
  }
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(
    JSON.stringify({ error: { message, type: errorType(status), code, ...extra } }),
  );
}

function sendDenial(res: http.ServerResponse, denial: OpencodeQuotaDenial): void {
  const status = denial.code === "quota_unavailable" ? 503 : 429;
  const extra: Record<string, unknown> = {};
  if (denial.resetsAt !== undefined) extra.resetsAt = denial.resetsAt;
  if (denial.localTime !== undefined) extra.localTime = denial.localTime;
  sendError(
    res,
    status,
    denial.code,
    QUOTA_MESSAGES[denial.code],
    extra,
    { "retry-after": String(denial.retryAfterSeconds) },
  );
}

function isAuthorized(req: http.IncomingMessage, clientKey: string): boolean {
  const header = req.headers.authorization;
  if (typeof header !== "string") return false;
  const match = /^Bearer\s+(.+)$/.exec(header);
  if (match === null) return false;
  const token = Buffer.from(match[1].trim(), "utf8");
  const expected = Buffer.from(clientKey, "utf8");
  return token.length === expected.length && timingSafeEqual(token, expected);
}

type BodyRead =
  | { ok: true; body: Buffer }
  | { ok: false; code: "body_too_large" | "client_aborted" };

function readBody(req: http.IncomingMessage, cap: number): Promise<BodyRead> {
  const declared = Number(req.headers["content-length"]);
  if (Number.isFinite(declared) && declared > cap) {
    req.resume();
    return Promise.resolve({ ok: false, code: "body_too_large" });
  }

  const { promise, resolve } = Promise.withResolvers<BodyRead>();
  const chunks: Buffer[] = [];
  let total = 0;
  let settled = false;
  const settle = (result: BodyRead): void => {
    if (settled) return;
    settled = true;
    resolve(result);
  };

  req.on("data", (chunk: Buffer) => {
    if (settled) return;
    total += chunk.length;
    if (total > cap) {
      chunks.length = 0;
      req.resume();
      settle({ ok: false, code: "body_too_large" });
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => settle({ ok: true, body: Buffer.concat(chunks, total) }));
  req.on("error", () => settle({ ok: false, code: "client_aborted" }));
  req.on("aborted", () => settle({ ok: false, code: "client_aborted" }));
  return promise;
}

interface ChatBody {
  model: OpencodeModelId;
  bytes: Buffer;
}

function parseChatBody(body: Buffer): { ok: true; chat: ChatBody } | { ok: false; status: number; code: OpencodeErrorCode; message: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString("utf8"));
  } catch {
    return { ok: false, status: 400, code: "invalid_json", message: "request body is not valid JSON" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, status: 400, code: "invalid_json", message: "request body must be a JSON object" };
  }
  const record = parsed as Record<string, unknown>;
  if (typeof record.model !== "string" || record.model === "") {
    return { ok: false, status: 400, code: "model_required", message: "model is required" };
  }
  if (!isOpencodeModel(record.model)) {
    return { ok: false, status: 404, code: "model_not_found", message: `unknown model: ${record.model}` };
  }
  if (record.stream !== true) {
    return { ok: false, status: 400, code: "stream_required", message: "stream must be true" };
  }
  return { ok: true, chat: { model: record.model, bytes: body } };
}

function describeError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const cause = err.cause;
  return cause instanceof Error ? `${err.message}: ${cause.message}` : err.message;
}

function streamUpstream(
  res: http.ServerResponse,
  upstream: Response,
  label: string,
  logger: Logger,
  startedAt: number,
): Promise<void> {
  if (!upstream.body) {
    res.end();
    logger.debug(`${label} -> completed in ${Date.now() - startedAt} ms (empty body)`);
    return Promise.resolve();
  }

  const { promise, resolve } = Promise.withResolvers<void>();
  const source = Readable.fromWeb(upstream.body as NodeWebReadableStream<Uint8Array>);
  let sourceError: unknown = null;
  source.on("error", (err: Error) => {
    sourceError = err;
  });
  pipeline(source, res, (err) => {
    const ms = Date.now() - startedAt;
    if (!err) {
      logger.debug(`${label} -> streamed ${ms} ms`);
    } else if (sourceError !== null) {
      logger.state(`${label}: upstream stream broke after ${ms} ms: ${describeError(sourceError)}`);
    } else {
      logger.state(`${label}: client disconnected after ${ms} ms`);
    }
    resolve();
  });
  return promise;
}

function chatResponseHeaders(upstream: Response): http.OutgoingHttpHeaders {
  const headers: http.OutgoingHttpHeaders = {
    "content-type":
      upstream.headers.get("content-type") ??
      (upstream.ok ? "text/event-stream" : "application/json"),
  };
  const cacheControl = upstream.headers.get("cache-control");
  if (cacheControl !== null) headers["cache-control"] = cacheControl;
  return headers;
}

export function createOpencodeProvider(options: OpencodeProviderOptions): Provider {
  if (!options.clientKey) throw new Error("opencode provider requires a client key");
  if (!options.apiKey) throw new Error("opencode provider requires an upstream key");

  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? (() => Date.now());
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const upstreamBase = (options.upstreamBase ?? DEFAULT_UPSTREAM_BASE).replace(/\/+$/, "");
  const upstreamUrl = `${upstreamBase}${UPSTREAM_CHAT_PATH}`;
  const logger = options.logger ?? createLogger("opencode", "OPENCODE_LOG");
  const sourceAddress = (req: http.IncomingMessage): string | null =>
    options.sourceAddress?.(req) ?? req.socket.remoteAddress ?? null;

  const admission: AdmissionLimiter = createAdmissionLimiter({
    global: 5,
    perIp: 2,
    key: (req) => sourceAddress(req) ?? "unknown",
    normalize: normalizeSourceAddress,
  });

  async function handleChat(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    label: string,
  ): Promise<void> {
    const session = extractOpencodeSession(req.headers);
    if (!session.ok) {
      logger.state(`${label}: ${session.code}`);
      sendError(res, 400, session.code, session.code.replace(/_/g, " "));
      return;
    }
    const sessionLabel = sessionLogLabel(session.mapped);
    logger.debug(`${label}: session ${sessionLabel}`);

    const read = await readBody(req, maxBodyBytes);
    if (!read.ok) {
      if (read.code === "body_too_large") {
        logger.state(`${label}: body over ${maxBodyBytes} bytes`);
        sendError(res, 413, "body_too_large", `request body exceeds ${maxBodyBytes} bytes`);
      }
      return;
    }
    const parsed = parseChatBody(read.body);
    if (!parsed.ok) {
      logger.state(`${label}: ${parsed.code}`);
      sendError(res, parsed.status, parsed.code, parsed.message);
      return;
    }

    const denial = options.quota.check(parsed.chat.model, new Date(now()));
    if (denial !== null) {
      logger.state(`${label}: ${denial.code} (retry ${denial.retryAfterSeconds}s)`);
      sendDenial(res, denial);
      return;
    }

    const grant = admission.acquire(req);
    if (!grant.allowed) {
      logger.state(`${label}: concurrency_limit ${grant.reason}`);
      sendError(
        res,
        409,
        "concurrency_limit",
        "too many active generation requests",
        { reason: grant.reason },
        { "retry-after": "1" },
      );
      return;
    }
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      grant.release();
    };
    res.once("close", release);

    let upstreamSettled = false;
    const abort = new AbortController();
    res.on("close", () => {
      if (!res.writableFinished) abort.abort();
    });

    try {
      const startedAt = Date.now();
      // undici accepts Buffer; the DOM BodyInit type does not include it.
      const upstreamBody = parsed.chat.bytes as unknown as BodyInit;
      let upstream: Response;
      try {
        upstream = await fetchImpl(upstreamUrl, {
          method: "POST",
          headers: {
            authorization: `Bearer ${options.apiKey}`,
            "x-opencode-session": session.mapped,
            "user-agent": options.userAgent,
            "content-type": "application/json",
            accept: "text/event-stream",
          },
          body: upstreamBody,
          signal: abort.signal,
        });
      } catch (err) {
        if (res.destroyed || abort.signal.aborted) return;
        logger.state(`${label}: upstream connect failed: ${describeError(err)}`);
        sendError(res, 502, "upstream_connect_failed", "upstream connect failed");
        return;
      }
      upstreamSettled = upstream.status !== 401;
      logger.debug(`${label} -> ${upstream.status} in ${Date.now() - startedAt} ms`);

      if (upstream.status === 401) {
        void upstream.body?.cancel().catch(() => undefined);
        logger.state(`${label}: upstream rejected the server credential`);
        sendError(res, 502, "upstream_auth_failed", "upstream rejected the server credential");
        return;
      }

      res.writeHead(upstream.status, chatResponseHeaders(upstream));
      await streamUpstream(res, upstream, label, logger, startedAt);
    } finally {
      release();
      if (upstreamSettled) options.quota.noteCompleted();
    }
  }

  return {
    id: "opencode",
    handle(req, res): void {
      const url = new URL(req.url ?? "/", "http://localhost");
      const label = `${req.method ?? "GET"} ${url.pathname}`;
      const address = sourceAddress(req);

      if (!options.allowList.allows(address)) {
        logger.state(`source ${address ?? "unknown"} not allowed (${label})`);
        sendError(res, 403, "source_not_allowed", "source address is not allowed");
        return;
      }
      if (!isAuthorized(req, options.clientKey)) {
        logger.state(`unauthorized request (${label})`);
        sendError(res, 401, "unauthorized", "invalid or missing bearer token");
        return;
      }

      void (async () => {
        if (url.pathname === MODELS_PATH) {
          if (req.method !== "GET") {
            sendError(res, 405, "method_not_allowed", "method not allowed", {}, { allow: "GET" });
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ object: "list", data: modelsCatalog() }));
          return;
        }
        if (url.pathname === CHAT_PATH) {
          if (req.method !== "POST") {
            sendError(res, 405, "method_not_allowed", "method not allowed", {}, { allow: "POST" });
            return;
          }
          await handleChat(req, res, label);
          return;
        }
        sendError(res, 404, "not_found", "not found");
      })().catch((err: unknown) => {
        logger.state(`${label}: proxy error: ${describeError(err)}`);
        if (res.destroyed) return;
        if (res.headersSent) {
          res.destroy(err instanceof Error ? err : new Error(String(err)));
          return;
        }
        sendError(res, 500, "internal_error", "internal proxy error");
      });
    },
  };
}

export function createOpencodeProxyServer(options: OpencodeProviderOptions): http.Server {
  return createProviderServer(createOpencodeProvider(options));
}
