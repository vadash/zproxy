/**
 * Local Anthropic-compatible proxy for the ZCode coding-plan gateway.
 *
 * Runs on Node (not Cloudflare Workers): the signing handshake to api.z.ai
 * is WAF-blocked from datacenter egress, so it must run from local egress.
 * Clients authenticate with ZPROXY_KEY (x-api-key first, then Authorization:
 * Bearer). The upstream credential is server-held, parsed once at startup,
 * and never accepted from a client.
 *
 * The bare route never parses a body and streams the reply end-to-end. The
 * `/buffered` route is the deliberate exception: it rewrites `stream` to
 * false, buffers the whole reply, and replays it as SSE (zcode-buffered.ts),
 * because the gateway drops the socket mid-stream and a streaming turn then
 * dies with partial output and no retry. Request bodies are read into memory
 * when they fit the retry cap (8 MiB), so a 401 retry can replay them; bigger
 * ones stream as the bytes read so far plus the live remainder, and a gateway
 * answer that arrives while such a body is still in flight surfaces as
 * undici's transport failure (`TypeError: fetch failed`) instead of the
 * gateway's reply. Gateway-401 bodies (small error JSON) are buffered, capped
 * at 64KB, to classify the failure before retrying or surfacing it.
 */

import type { ReadableStream as NodeWebReadableStream } from "node:stream/web";
import { createHash, timingSafeEqual } from "node:crypto";
import http from "node:http";
import { Readable, Transform, pipeline } from "node:stream";
import { createAdmissionLimiter, type AdmissionLimiter } from "./admission";
import {
  PING_FRAME,
  imageDropMessage,
  parseBufferedMessage,
  parseErrorEnvelope,
  rewriteBufferedBody,
  splitBufferedSlug,
  sseErrorFrame,
  synthesizeSse,
} from "./zcode-buffered";
import { ZCODE_APP_VERSION } from "./zcode-headers";
import { keyLabel, zcodeDebug, zcodeState } from "./zcode-log";
import { rewriteRequestBodyModel } from "./zcode-model";
import { createProviderServer, type Provider } from "./provider";
import type { SourceAllowList } from "./source-allowlist";
import {
  applyZcodeSigning,
  clearZcodeVerify401s,
  evictZcodeSigningKey,
  extractZcodeVerifyReason,
  parseZcodeCredential,
  recordZcodeVerify401,
  type ZcodeCredential,
  type ZcodeSigningOutcome,
} from "./zcode-signing";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Authorization, Content-Type, Accept, X-Api-Key, Anthropic-Version",
};

/**
 * Forwarded request-body/content headers; identity is replaced wholesale.
 * `anthropic-beta` is deliberately absent: the gateway routes on it and
 * answers glm-5.4 with 529 overloaded_error (code 1305) for any beta it does
 * not expect. SillyTavern sends `output-128k-2025-02-19,context-1m-2025-08-07`
 * (plus caching/tools/effort betas) on every request, so forwarding it broke
 * every ST turn (2026-11-23). The ZCode client sends no such header to this
 * gateway; caching and tools ride in the body.
 */
const PASSTHROUGH_HEADERS = ["content-type", "accept", "anthropic-version"] as const;

/**
 * Largest request body buffered, so it can be re-sent on a retry.
 *
 * Buffering is not only about retries. undici fails a request whenever the
 * gateway answers 401 while the body is still being streamed (`TypeError:
 * fetch failed`, cause `expected non-null body source`) - and 401 is exactly
 * what the gateway sends for a rejected credential, the case the retry
 * ladder exists for. A buffered body is unaffected, so anything a harness
 * realistically sends (JSON, base64 images) must fit here.
 *
 * The cap is deliberately far above real traffic: this endpoint serves
 * coding-plan harnesses whose context window is 300k tokens most of the time
 * and 500k at the hard maximum, i.e. a few MB of request body at worst. A
 * body over the cap still streams through, but a 401 on it surfaces as that
 * transport failure instead of the gateway's reply - do not chase that case.
 */
const REPLAY_BODY_CAP_BYTES = 8 * 1024 * 1024;

function sendError(res: http.ServerResponse, status: number, message: string): void {
  if (!res.headersSent) {
    res.writeHead(status, { "Content-Type": "application/json", ...CORS_HEADERS });
  }
  res.end(JSON.stringify({ error: message }));
}

/** Client key from x-api-key, else Authorization without the Bearer prefix. */
function readClientKey(req: http.IncomingMessage): string | null {
  const apiKey = req.headers["x-api-key"];
  if (typeof apiKey === "string" && apiKey.trim()) return apiKey.trim();
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.startsWith("Bearer ")) {
    const token = auth.slice("Bearer ".length).trim();
    if (token) return token;
  }
  return null;
}

/**
 * Constant-time client-key comparison. Hashing both sides first keeps the
 * comparison length-independent, so a wrong-length key leaks no timing.
 */
function isAuthorized(req: http.IncomingMessage, clientKey: string): boolean {
  const provided = readClientKey(req);
  if (provided === null) return false;
  const actual = createHash("sha256").update(provided).digest();
  const expected = createHash("sha256").update(clientKey).digest();
  return timingSafeEqual(actual, expected);
}

/**
 * The inbound body, prepared for the upstream call.
 *
 * It is buffered whenever it fits the cap, so a retry can re-send exactly
 * the same bytes. A body without content-length is buffered too, and that is
 * the point: undici fails a request whose body is still streaming when the
 * response is 401 (`TypeError: fetch failed`, cause `expected non-null body
 * source`) - and the gateway answers 401 for every rejected credential, so
 * forwarding a live stream turned the gateway's answer into a 500 and killed
 * the retry ladder for that request. Above the cap the buffered prefix is
 * handed over followed by the live remainder: memory stays bounded, but that
 * body cannot be replayed.
 */
interface ForwardBody {
  /** Bytes to send upstream; null when the request carries no body. */
  body: Uint8Array<ArrayBuffer> | ReadableStream | null;
  /** True when `body` is fully buffered, so a retry can re-send it. */
  replayable: boolean;
}

/**
 * The buffered prefix, then the rest of the request as it arrives. The
 * request is paused by the caller, so nothing is lost in between.
 */
function prefixThenLive(prefix: Buffer[], req: http.IncomingMessage): ReadableStream {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of prefix) controller.enqueue(new Uint8Array(chunk));
      req.on("data", (chunk: Buffer) => controller.enqueue(new Uint8Array(chunk)));
      req.on("end", () => controller.close());
      req.on("error", (err: Error) => controller.error(err));
      req.on("aborted", () => controller.error(new Error("client aborted the request body")));
      req.resume();
    },
  }) as unknown as ReadableStream;
}

/**
 * Reads the inbound body: the whole thing when it fits the cap, otherwise
 * the bytes read so far plus a live stream of the rest.
 *
 * Event-driven on purpose. Leaving a `for await` loop over the request early
 * (break or return) calls the iterator's `return()`, which destroys the
 * request and throws `AbortError` at whoever tries to read the remainder;
 * `pause()` instead keeps the rest of the body readable.
 */
async function readForwardBody(req: http.IncomingMessage, hasBody: boolean): Promise<ForwardBody> {
  if (!hasBody) return { body: null, replayable: true };
  return await new Promise<ForwardBody>((resolve, reject) => {
    const prefix: Buffer[] = [];
    let total = 0;
    let settled = false;

    function detach(): void {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
    }

    function onData(chunk: Buffer): void {
      prefix.push(chunk);
      total += chunk.length;
      if (total <= REPLAY_BODY_CAP_BYTES) return;
      settled = true;
      detach();
      // Stop draining and hand the bytes over: the rest streams through, so
      // memory stays bounded even for a huge body.
      req.pause();
      resolve({ body: prefixThenLive(prefix, req), replayable: false });
    }

    function onEnd(): void {
      if (settled) return;
      settled = true;
      detach();
      resolve({
        body: new Uint8Array(Buffer.concat(prefix)) as Uint8Array<ArrayBuffer>,
        replayable: true,
      });
    }

    function onError(err: Error): void {
      if (settled) return;
      settled = true;
      detach();
      reject(err);
    }

    function onAborted(): void {
      onError(new Error("client aborted the request body"));
    }

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
  });
}

/**
 * Gateway call. Kept on fetch deliberately: a request whose body is still in
 * flight when the gateway replies with 401 fails at the transport layer
 * (`TypeError: fetch failed`), which is exactly the reply a rejected
 * credential gets, so such a body would reach the client as a 500 - but only
 * above the buffer cap, since a buffered body of any size survives. A raw
 * node client was measured to deliver that 401 at any size, yet it answered
 * `404 page not found` on the paid gateway base where fetch is served, so it
 * is not a drop-in swap.
 */
async function fetchUpstream(
  gatewayBase: string,
  req: http.IncomingMessage,
  url: URL,
  headers: Headers,
  forward: ForwardBody,
  signal: AbortSignal,
): Promise<Response> {
  return fetch(`${gatewayBase}${url.pathname}${url.search}`, {
    method: req.method,
    headers,
    signal,
    ...(forward.body === null
      ? {}
      : { body: forward.body, duplex: "half" as const }),
  });
}

const signOpts = (req: http.IncomingMessage) => ({
  now: Date.now(),
  clientVersion: ZCODE_APP_VERSION,
  // Header-less clients (SillyTavern) get a stable upstream session per
  // source address; a client's ephemeral TCP source port cannot serve as
  // identity because pooled connections reopen.
  fallbackSessionKey: req.socket.remoteAddress || "unknown",
});

/** undici hides the transport cause behind "fetch failed"; keep it in the log. */
function describeError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  return err.cause === undefined ? err.message : `${err.message} (${String(err.cause)})`;
}

/** Only gateway-401 bodies are buffered (small error JSON); capped hard. */
const MAX_401_BODY_BYTES = 64 * 1024;

/**
 * A whole buffered reply must fit here. The measured shape is ~5 bytes per
 * output token, so this is far above any real turn; a reply over the cap is
 * surfaced as a failure instead of being replayed truncated.
 */
const MAX_BUFFERED_REPLY_BYTES = 8 * 1024 * 1024;

/**
 * How long the buffered route waits before committing SSE headers with a
 * ping. Failures under this window still reach the harness as a plain HTTP
 * status (clean and retryable); past it the headers are already gone, so the
 * ping keeps the harness's 300 s first-event watchdog from firing.
 */
const PING_HOLD_MS = 10_000;
const PING_INTERVAL_MS = 10_000;

const SSE_HEADERS: http.OutgoingHttpHeaders = {
  "content-type": "text/event-stream",
  "cache-control": "no-cache",
  ...CORS_HEADERS,
};

interface CappedBody {
  bytes: Uint8Array<ArrayBuffer>;
  /** True when the cap was reached, so the rest of the stream was cancelled. */
  truncated: boolean;
}

/**
 * Reads up to `cap` bytes of a response body, cancelling the stream beyond
 * the cap. Serves both the gateway-401 body (re-served to the client) and the
 * buffered route's whole reply.
 */
async function readCapped(body: ReadableStream<Uint8Array> | null, cap: number): Promise<CappedBody> {
  const reader = body?.getReader();
  if (!reader) return { bytes: new Uint8Array(0), truncated: false };
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
    if (total >= cap) {
      void reader.cancel().catch(() => {});
      break;
    }
  }
  const bytes = new Uint8Array(Math.min(total, cap));
  let offset = 0;
  for (const chunk of chunks) {
    if (offset === bytes.length) break;
    const slice = chunk.subarray(0, bytes.length - offset);
    bytes.set(slice, offset);
    offset += slice.length;
  }
  return { bytes, truncated: total >= cap };
}

/**
 * Commits the SSE headers after PING_HOLD_MS of waiting, then keeps the
 * response alive with pings.
 *
 * The wait runs from the outbound call, not from the reply: a non-stream
 * generation answers headers only when it finishes, which can take minutes,
 * and the harness aborts a request whose response headers never arrive. Past
 * the commit a failure can only be reported in-band, so the responder asks
 * `committed()` before it chooses a plain status.
 */
interface SsePing {
  committed(): boolean;
  stop(): void;
}

/** Ping timing, overridable from the factory so tests need not wait 10 s. */
interface SseTiming {
  holdMs: number;
  intervalMs: number;
}

/** Options for {@link createZcodeProxyServer}. */
export interface ZcodeProxyOptions {
  /** Client key every request must present. */
  clientKey?: string;
  /** Server-held upstream credential: coding-plan key or project-access token. */
  upstreamKey?: string;
  /** Sources allowed to reach the listener; checked before authentication. */
  allowList?: SourceAllowList;
  /** Delay before the buffered route commits SSE headers with a ping. */
  pingHoldMs?: number;
  /** Ping cadence once those headers are committed. */
  pingIntervalMs?: number;
}

/** One provider instance's fixed configuration. */
interface ZcodeRuntime {
  gatewayBase: string;
  clientKey: string;
  upstreamCredential: ZcodeCredential;
  allowList: SourceAllowList;
  timing: SseTiming;
  admission: AdmissionLimiter;
}

function createSsePing(res: http.ServerResponse, timing: SseTiming): SsePing {
  let committed = false;
  let interval: NodeJS.Timeout | undefined;
  const hold = setTimeout(() => {
    if (res.destroyed) return;
    committed = true;
    res.writeHead(200, SSE_HEADERS);
    res.write(PING_FRAME);
    interval = setInterval(() => {
      if (!res.destroyed) res.write(PING_FRAME);
    }, timing.intervalMs);
  }, timing.holdMs);
  return {
    committed: () => committed,
    stop: () => {
      clearTimeout(hold);
      clearInterval(interval);
    },
  };
}

/**
 * Serves a gateway reply on the buffered route.
 *
 * A non-200, an oversized reply, or a body the harness would misparse becomes
 * a plain HTTP failure while the headers are still ours to send, which is the
 * point of the route: the harness sees a clean, retryable error instead of a
 * truncated turn. Once the ping has committed the headers, the same failure
 * travels as an in-stream `error` event instead. A reply that bills too few
 * input tokens for the request's images is a failure too: replaying it would
 * hand the harness an answer that never saw them.
 */
async function respondBuffered(
  res: http.ServerResponse,
  label: string,
  upstream: Response,
  wantsSse: boolean,
  imageCount: number,
  startedAt: number,
  ping: SsePing | null,
): Promise<void> {
  const contentType = upstream.headers.get("content-type") ?? "application/octet-stream";

  const fail = (message: string, errorType = "api_error", status = 502): void => {
    const committed = ping?.committed() ?? false;
    ping?.stop();
    if (res.destroyed) return;
    if (committed) res.end(sseErrorFrame(errorType, message));
    else sendError(res, status, `buffered route: ${message}`);
    zcodeState(`${label}: ${message}`);
  };

  if (upstream.status !== 200 || !wantsSse) {
    let reply: CappedBody;
    try {
      reply = await readCapped(upstream.body, MAX_BUFFERED_REPLY_BYTES);
    } catch (err) {
      fail(`gateway reply failed: ${describeError(err)}`);
      return;
    }
    if (reply.truncated) {
      fail(`reply exceeded ${MAX_BUFFERED_REPLY_BYTES} bytes`);
      return;
    }
    // A slow gateway may already have made the headers SSE: its error then
    // has to travel as an event carrying the gateway's own type and message.
    if (ping?.committed() ?? false) {
      const envelope = parseErrorEnvelope(reply.bytes);
      fail(
        envelope?.message ?? `gateway answered ${upstream.status}`,
        envelope?.type ?? "api_error",
        upstream.status,
      );
      return;
    }
    ping?.stop();
    if (res.destroyed) {
      zcodeState(`${label}: client closed before the buffered reply arrived`);
      return;
    }
    res.writeHead(upstream.status, { "content-type": contentType, ...CORS_HEADERS });
    res.end(reply.bytes);
    zcodeDebug(
      `${label} -> ${upstream.status} buffered, not synthesized (${reply.bytes.byteLength} bytes, ${Date.now() - startedAt} ms)`,
    );
    return;
  }

  let reply: CappedBody;
  try {
    reply = await readCapped(upstream.body, MAX_BUFFERED_REPLY_BYTES);
  } catch (err) {
    fail(`gateway reply failed: ${describeError(err)}`);
    return;
  }
  if (reply.truncated) {
    fail(`reply exceeded ${MAX_BUFFERED_REPLY_BYTES} bytes`);
    return;
  }
  const message = parseBufferedMessage(reply.bytes);
  if (message === null) {
    fail("gateway reply is not a message envelope");
    return;
  }
  const dropMessage = imageDropMessage(imageCount, message.usage);
  if (dropMessage !== null) {
    fail(dropMessage);
    return;
  }
  const committed = ping?.committed() ?? false;
  ping?.stop();
  if (res.destroyed) {
    zcodeState(`${label}: client closed while the buffered reply was arriving`);
    return;
  }
  if (!committed) res.writeHead(200, SSE_HEADERS);
  const frames = synthesizeSse(message);
  res.end(frames);
  zcodeDebug(
    `${label} -> 200 synthesized SSE in ${Date.now() - startedAt} ms (${Buffer.byteLength(frames)} bytes)`,
  );
}

function handleRequest(
  runtime: ZcodeRuntime,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): void {
  const {
    gatewayBase,
    clientKey,
    upstreamCredential: credential,
    allowList,
    timing,
    admission,
  } = runtime;

  const source = req.socket.remoteAddress;
  if (!allowList.allows(source)) {
    zcodeState(`source ${source ?? "unknown"} not allowed`);
    sendError(res, 403, "source not allowed");
    return;
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, CORS_HEADERS);
    res.end();
    return;
  }

  if (!isAuthorized(req, clientKey)) {
    sendError(res, 401, "missing or invalid ZPROXY_KEY");
    return;
  }

  let ssePing: SsePing | null = null;
  let releaseSlot: (() => void) | undefined;
  void (async () => {
    try {
      const url = new URL(req.url ?? "/", `http://127.0.0.1`);
      const route = splitBufferedSlug(url.pathname);
      // SillyTavern's Claude source appends `/messages` to the proxy URL it
      // was configured with, so a base without `/v1` arrives as `/messages`.
      // Both harness shapes must reach the gateway's `/v1/messages`.
      const upstreamPath =
        route.upstreamPath === "/messages" ? "/v1/messages" : route.upstreamPath;
      const upstreamUrl = new URL(url);
      upstreamUrl.pathname = upstreamPath;
      // Only the messages call is rewritten; every other path under the slug
      // keeps the passthrough behaviour, with the slug stripped.
      const bufferedRoute =
        route.buffered && req.method === "POST" && upstreamPath === "/v1/messages";
      const label = `${req.method ?? "GET"} ${url.pathname}`;

      if (req.method === "POST" && upstreamPath === "/v1/messages") {
        const grant = admission.acquire(req);
        if (!grant.allowed) {
          res.writeHead(429, {
            "Content-Type": "application/json",
            "Retry-After": "1",
            ...CORS_HEADERS,
          });
          res.end(JSON.stringify({ error: "too many active generation requests" }));
          return;
        }
        releaseSlot = grant.release;
        // Disconnect can settle the response before the body or pipeline promise unwinds.
        res.once("close", releaseSlot);
      }

      const headers = new Headers();
      for (const name of PASSTHROUGH_HEADERS) {
        const value = req.headers[name];
        if (typeof value === "string" && value) headers.set(name, value);
      }
      headers.set("x-api-key", credential.credential);
      // Inbound session identity feeds the header shaper: x-session-id is
      // derived from it, and applyZcodeHeaders strips every session-named
      // header again, so none of these reach upstream.
      for (const [name, value] of Object.entries(req.headers)) {
        if (!name.includes("session")) continue;
        headers.set(name, Array.isArray(value) ? value.join(", ") : value ?? "");
      }

      // A retry must re-send the body, so only a request whose body was
      // buffered (or that has none at all) can be retried; an oversized
      // body cannot be replayed and its 401 is surfaced instead.
      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      const forward = await readForwardBody(req, hasBody);

      let sendForward = forward;
      let wantsSse = false;
      let imageCount = 0;
      let modelRewrite: { from: string; to: string } | null = null;
      if (bufferedRoute) {
        if (forward.body === null) {
          sendError(res, 400, "buffered route: POST /v1/messages needs a JSON body");
          return;
        }
        if (!forward.replayable || !(forward.body instanceof Uint8Array)) {
          // The rewrite needs the whole body in memory. Refusing beats
          // rewriting half a request.
          sendError(
            res,
            413,
            `buffered route: request body is over the ${REPLAY_BODY_CAP_BYTES} byte rewrite cap`,
          );
          return;
        }
        const rewrite = rewriteBufferedBody(forward.body);
        if (rewrite === null) {
          sendError(res, 400, "buffered route: request body is not a JSON object");
          return;
        }
        sendForward = { body: rewrite.body, replayable: true };
        wantsSse = rewrite.sse;
        imageCount = rewrite.images;
        modelRewrite = rewrite.model;
      } else if (
        req.method === "POST" &&
        upstreamPath === "/v1/messages" &&
        forward.body instanceof Uint8Array
      ) {
        // The bare route streams, but a body under the replay cap is already
        // in memory: parse it only to map a Claude model name, and forward the
        // original bytes when there is nothing to rewrite.
        const rewrite = rewriteRequestBodyModel(forward.body);
        if (rewrite !== null) {
          sendForward = { body: rewrite.body, replayable: true };
          modelRewrite = { from: rewrite.from, to: rewrite.to };
        }
      }
      if (modelRewrite !== null) {
        zcodeDebug(`${label}: model ${modelRewrite.from} -> ${modelRewrite.to}`);
      }

      // A client that goes away must stop the upstream call instead of
      // leaving it to generate into a discarded reply.
      const abort = new AbortController();
      res.on("close", () => {
        if (!res.writableFinished) abort.abort();
      });

      // The wait runs from this point, not from the reply: a non-stream
      // generation answers headers only when it is done, and the harness
      // aborts a request that never answers.
      if (bufferedRoute && wantsSse) ssePing = createSsePing(res, timing);

      const startedAt = Date.now();

      let upstream!: Response;
      let body401!: Uint8Array<ArrayBuffer> | null;
      let outcome!: ZcodeSigningOutcome;
      let upstreamError: unknown = null;
      const reattempt = async (): Promise<boolean> => {
        try {
          outcome = await applyZcodeSigning(headers, credential, signOpts(req));
          upstream = await fetchUpstream(gatewayBase, req, upstreamUrl, headers, sendForward, abort.signal);
          body401 = upstream.status === 401 ? (await readCapped(upstream.body, MAX_401_BODY_BYTES)).bytes : null;
          return true;
        } catch (err) {
          upstreamError = err;
          return false;
        }
      };
      /** The gateway call died: plain 502, or in-band if the ping owns the headers. */
      const reportUpstreamFailure = (): void => {
        const message = `gateway call failed: ${describeError(upstreamError)}`;
        const committed = ssePing?.committed() ?? false;
        ssePing?.stop();
        if (!res.destroyed) {
          if (committed) res.end(sseErrorFrame("api_error", message));
          else sendError(res, 502, `buffered route: ${message}`);
        }
        zcodeState(`${label}: ${message}`);
      };
      // The passthrough route keeps surfacing a transport failure through the
      // outer handler; the buffered route must answer itself, because the
      // ping may already have committed the response.
      const attempt = async (): Promise<boolean> => {
        if (await reattempt()) return true;
        if (!bufferedRoute) throw upstreamError;
        reportUpstreamFailure();
        return false;
      };

      if (!(await attempt())) return;
      if (body401 !== null && !sendForward.replayable) {
        // The request body stream is spent: a retry would re-send nothing.
        zcodeState(
          `key ${keyLabel(credential.apiKeyId)}: gateway 401 with a body too large to replay — surfaced without a retry`,
        );
      } else if (body401 !== null && extractZcodeVerifyReason(body401) !== null) {
        // The gateway rejects our signature, not the credential: re-handshake
        // and retry once. A second consecutive VERIFY_* 401 trips the
        // permanent unsigned bypass for this key, and one last unsigned
        // attempt decides what the client sees.
        if (!recordZcodeVerify401(credential.apiKeyId)) {
          zcodeState(`key ${keyLabel(credential.apiKeyId)}: gateway rejected the signature — re-handshaking`);
          evictZcodeSigningKey(credential.apiKeyId);
          if (!(await attempt())) return;
          if (
            body401 !== null &&
            extractZcodeVerifyReason(body401) !== null &&
            recordZcodeVerify401(credential.apiKeyId)
          ) {
            if (!(await attempt())) return;
          }
        }
      } else if (body401 !== null) {
        // Plain 401 (bad credential): keep the legacy evict-and-retry-once,
        // then surface the failure instead of masking it.
        evictZcodeSigningKey(credential.apiKeyId);
        if (!(await attempt())) return;
      }
      // Any non-VERIFY_* final response breaks the consecutive-failure streak.
      if (body401 === null || extractZcodeVerifyReason(body401) === null) {
        clearZcodeVerify401s(credential.apiKeyId);
      }
      if (body401 !== null) {
        // The buffered 401 body is re-served to the client as a regular body.
        upstream = new Response(body401, {
          status: upstream.status,
          headers: {
            "content-type": upstream.headers.get("content-type") ?? "application/octet-stream",
          },
        });
      }
      zcodeDebug(
        `${label} -> ${upstream.status} (${outcome.signed ? "signed" : `unsigned: ${outcome.reason}`})`,
      );

      if (bufferedRoute) {
        await respondBuffered(res, label, upstream, wantsSse, imageCount, startedAt, ssePing);
        return;
      }

      res.writeHead(upstream.status, {
        "content-type": upstream.headers.get("content-type") ?? "application/octet-stream",
        ...CORS_HEADERS,
      });
      if (!upstream.body) {
        res.end();
        zcodeDebug(`${label} -> completed in ${Date.now() - startedAt} ms (empty body)`);
        return;
      }
      // pipeline, not pipe: pipe() leaves the source stream without an error
      // listener, so an upstream abort mid-stream ("other side closed") crashed
      // the whole process. pipeline wires errors on both ends.
      const source = Readable.fromWeb(upstream.body as NodeWebReadableStream<Uint8Array>);
      // pipeline reports one error for both ends, so keep the source's own
      // error: without it an upstream abort is indistinguishable from a client
      // disconnect, and that distinction is the whole diagnostic.
      let sourceError: unknown = null;
      source.on("error", (err: Error) => {
        sourceError = err;
      });
      // Count what actually crossed, not socket bytes: the socket is already
      // gone by the time the callback runs, so a delta would read 0.
      let forwarded = 0;
      const counter = new Transform({
        transform(chunk: Buffer, _encoding, callback) {
          forwarded += chunk.length;
          callback(null, chunk);
        },
      });
      const { promise: responseStreamed, resolve: responseStreamedResolve } =
        Promise.withResolvers<void>();
      pipeline(source, counter, res, (err) => {
        const ms = Date.now() - startedAt;
        if (!err) {
          zcodeDebug(`${label} -> streamed ${ms} ms (${forwarded} bytes)`);
        } else if (sourceError !== null) {
          zcodeState(`${label}: gateway stream broke after ${ms} ms (${forwarded} bytes): ${describeError(sourceError)}`);
        } else {
          zcodeState(`${label}: client closed the response after ${ms} ms (${forwarded} bytes)`);
        }
        responseStreamedResolve();
      });
      await responseStreamed;
    } catch (err) {
      ssePing?.stop();
      zcodeState(`${req.method ?? "GET"} ${req.url ?? "/"}: proxy error: ${describeError(err)}`);
      if (res.destroyed) return;
      if (res.headersSent) {
        res.destroy(err instanceof Error ? err : new Error(String(err)));
      } else {
        sendError(res, 500, String(err));
      }
    } finally {
      releaseSlot?.();
    }
  })();
}

export function createZcodeProvider(
  gatewayBase: string,
  options: ZcodeProxyOptions = {},
): Provider {
  if (!options.clientKey) throw new Error("zcode provider requires a client key");
  if (!options.upstreamKey) throw new Error("zcode provider requires an upstream key");
  const upstreamCredential = parseZcodeCredential(options.upstreamKey);
  if (upstreamCredential === null) throw new Error("zcode upstream key is malformed");
  if (!options.allowList) throw new Error("zcode provider requires a source allow list");

  const runtime: ZcodeRuntime = {
    gatewayBase,
    clientKey: options.clientKey,
    upstreamCredential,
    allowList: options.allowList,
    timing: {
      holdMs: options.pingHoldMs ?? PING_HOLD_MS,
      intervalMs: options.pingIntervalMs ?? PING_INTERVAL_MS,
    },
    admission: createAdmissionLimiter({
      global: 3,
      perIp: 2,
      exemptLoopbackPerIp: true,
    }),
  };
  return {
    id: "zcode",
    handle(req, res): void {
      handleRequest(runtime, req, res);
    },
  };
}

export function createZcodeProxyServer(
  gatewayBase: string,
  options: ZcodeProxyOptions = {},
): http.Server {
  return createProviderServer(createZcodeProvider(gatewayBase, options));
}
