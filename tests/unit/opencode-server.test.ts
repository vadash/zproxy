import { afterEach, describe, expect, it } from "vitest";
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import {
  createOpencodeProxyServer,
  type OpencodeProviderOptions,
} from "../../src/opencode-provider";
import { OPENCODE_DEEPSEEK_MODEL, OPENCODE_MUSE_MODEL } from "../../src/opencode-models";
import type { OpencodeQuota, OpencodeQuotaDenial } from "../../src/opencode-quota";
import { mapOpencodeSession } from "../../src/opencode-session";
import type { SourceAllowList } from "../../src/source-allowlist";

const CLIENT_KEY = "client-key-1234567890";
const UPSTREAM_KEY = "upstream-key-server-side";

const allowAll: SourceAllowList = { cidrs: ["0.0.0.0/0", "::/0"], allows: () => true };
const allowNone: SourceAllowList = { cidrs: [], allows: () => false };

interface UpstreamCall {
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
}

interface Upstream {
  base: string;
  calls: UpstreamCall[];
}

async function startUpstream(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<Upstream> {
  const calls: UpstreamCall[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      calls.push({
        url: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
      handler(req, res);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  return {
    base: `http://127.0.0.1:${port}`,
    calls,
  };
}

const servers: Server[] = [];

function closeServer(server: Server): Promise<void> {
  server.closeAllConnections();
  return new Promise((resolve) => server.close(() => resolve()));
}

interface Proxy {
  url: string;
  close: () => Promise<void>;
}

async function startProxy(
  options: Pick<OpencodeProviderOptions, "quota" | "upstreamBase"> &
    Partial<OpencodeProviderOptions>,
): Promise<Proxy> {
  const server = createOpencodeProxyServer({
    clientKey: CLIENT_KEY,
    apiKey: UPSTREAM_KEY,
    userAgent: "omp/test",
    allowList: allowAll,
    ...options,
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => closeServer(server),
  };
}

function fakeQuota(denial: OpencodeQuotaDenial | null = null): {
  quota: OpencodeQuota;
  completions: () => number;
} {
  let completions = 0;
  return {
    quota: {
      check: () => denial,
      noteCompleted: () => {
        completions += 1;
      },
    },
    completions: () => completions,
  };
}

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return { authorization: `Bearer ${CLIENT_KEY}`, ...extra };
}

function chatBody(model = OPENCODE_DEEPSEEK_MODEL, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ model, stream: true, messages: [{ role: "user", content: "hi" }], ...extra });
}

function postChat(
  proxy: Proxy,
  body: string,
  headers: Record<string, string> = {},
  signal?: AbortSignal,
): Promise<Response> {
  return fetch(`${proxy.url}/v1/chat/completions`, {
    method: "POST",
    headers: authHeaders({ "content-type": "application/json", ...headers }),
    body,
    signal,
  });
}

async function jsonBody(res: Response): Promise<Record<string, unknown>> {
  return (await res.json()) as Record<string, unknown>;
}

function errorOf(body: Record<string, unknown>): Record<string, unknown> {
  return body.error as Record<string, unknown>;
}

const sseUpstream = (req: IncomingMessage, res: ServerResponse): void => {
  res.writeHead(200, {
    "content-type": "text/event-stream",
    "cache-control": "no-cache",
    "set-cookie": "upstream=secret",
  });
  res.end('data: {"id":"chatcmpl-1"}\n\n');
};

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => closeServer(server)));
});

describe("opencode server routing and auth", () => {
  it("serves exactly the two model objects with a valid bearer token", async () => {
    let quotaChecks = 0;
    const proxy = await startProxy({
      quota: {
        check: () => {
          quotaChecks += 1;
          return null;
        },
        noteCompleted: () => undefined,
      },
      upstreamBase: "http://127.0.0.1:1",
    });

    const res = await fetch(`${proxy.url}/v1/models`, { headers: authHeaders() });
    expect(res.status).toBe(200);
    expect(await jsonBody(res)).toEqual({
      object: "list",
      data: [
        { id: OPENCODE_DEEPSEEK_MODEL, object: "model" },
        { id: OPENCODE_MUSE_MODEL, object: "model" },
      ],
    });
    expect(quotaChecks).toBe(0);
  });

  it("rejects a missing or wrong bearer token", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });

    const missing = await fetch(`${proxy.url}/v1/models`);
    expect(missing.status).toBe(401);
    expect(errorOf(await jsonBody(missing)).code).toBe("unauthorized");

    const wrong = await fetch(`${proxy.url}/v1/models`, {
      headers: { authorization: "Bearer wrong" },
    });
    expect(wrong.status).toBe(401);
  });

  it("rejects a source outside the allowlist before auth", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({
      quota,
      allowList: allowNone,
      upstreamBase: "http://127.0.0.1:1",
    });

    const res = await fetch(`${proxy.url}/v1/models`, { headers: authHeaders() });
    expect(res.status).toBe(403);
    expect(errorOf(await jsonBody(res)).code).toBe("source_not_allowed");
  });

  it("returns 404 for unknown paths and 405 for the wrong method", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });

    expect((await fetch(`${proxy.url}/v1/responses`, { headers: authHeaders() })).status).toBe(404);
    expect((await fetch(`${proxy.url}/nope`, { headers: authHeaders() })).status).toBe(404);

    const modelsPost = await fetch(`${proxy.url}/v1/models`, {
      method: "POST",
      headers: authHeaders(),
    });
    expect(modelsPost.status).toBe(405);
    expect(errorOf(await jsonBody(modelsPost)).code).toBe("method_not_allowed");

    const chatGet = await fetch(`${proxy.url}/v1/chat/completions`, { headers: authHeaders() });
    expect(chatGet.status).toBe(405);
  });
});

describe("opencode chat validation", () => {
  it("rejects invalid JSON, a missing model, an unknown model, and stream false", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });

    const invalid = await postChat(proxy, "{not json", { "x-opencode-session": "s" });
    expect(invalid.status).toBe(400);
    expect(errorOf(await jsonBody(invalid)).code).toBe("invalid_json");

    const missing = await postChat(proxy, JSON.stringify({ stream: true }), {
      "x-opencode-session": "s",
    });
    expect(missing.status).toBe(400);
    expect(errorOf(await jsonBody(missing)).code).toBe("model_required");

    const unknown = await postChat(proxy, chatBody("other-model"), {
      "x-opencode-session": "s",
    });
    expect(unknown.status).toBe(404);
    expect(errorOf(await jsonBody(unknown)).code).toBe("model_not_found");

    const noStream = await postChat(proxy, chatBody(OPENCODE_DEEPSEEK_MODEL, { stream: false }), {
      "x-opencode-session": "s",
    });
    expect(noStream.status).toBe(400);
    expect(errorOf(await jsonBody(noStream)).code).toBe("stream_required");
  });

  it("rejects a missing or ambiguous session before reading the body", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });

    const missing = await postChat(proxy, chatBody());
    expect(missing.status).toBe(400);
    expect(errorOf(await jsonBody(missing)).code).toBe("missing_session");

    const ambiguous = await postChat(proxy, chatBody(), {
      "x-client-id": "550e8400-e29b-41d4-a716-446655440000",
      "x-device-id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
    });
    expect(ambiguous.status).toBe(400);
    expect(errorOf(await jsonBody(ambiguous)).code).toBe("ambiguous_session");
  });

  it("rejects an oversized body with 413", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({
      quota,
      upstreamBase: "http://127.0.0.1:1",
      maxBodyBytes: 32,
    });

    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(res.status).toBe(413);
    expect(errorOf(await jsonBody(res)).code).toBe("body_too_large");
  });
});

describe("opencode upstream call", () => {
  it("forwards exact bytes with server identity and mapped session", async () => {
    const upstream = await startUpstream(sseUpstream);
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: upstream.base });

    const body = '{ "model" : "deepseek-v4.1-flash", "stream" : true, "messages" : [] }';
    const res = await postChat(proxy, body, {
      "x-opencode-session": "raw-session-value",
      cookie: "client=secret",
      "x-forwarded-for": "203.0.113.99",
      "user-agent": "client-agent/1",
    });

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/event-stream");
    expect(res.headers.get("cache-control")).toBe("no-cache");
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(await res.text()).toBe('data: {"id":"chatcmpl-1"}\n\n');

    expect(upstream.calls).toHaveLength(1);
    const call = upstream.calls[0];
    expect(call.url).toBe("/openai/v1/chat/completions");
    expect(call.body).toBe(body);
    expect(call.headers.authorization).toBe(`Bearer ${UPSTREAM_KEY}`);
    expect(call.headers["x-opencode-session"]).toBe(mapOpencodeSession("raw-session-value"));
    expect(call.headers["user-agent"]).toBe("omp/test");
    expect(call.headers["content-type"]).toBe("application/json");
    expect(call.headers.accept).toBe("text/event-stream");
    expect(call.headers.cookie).toBeUndefined();
    expect(call.headers["x-forwarded-for"]).toBeUndefined();
  });

  it("requests a quota refresh after a completed generation", async () => {
    const upstream = await startUpstream(sseUpstream);
    const { quota, completions } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: upstream.base });

    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    await res.text();
    expect(completions()).toBe(1);
  });

  it("passes a non-2xx upstream status and body through", async () => {
    const upstream = await startUpstream((_req, res) => {
      res.writeHead(500, { "content-type": "application/json" });
      res.end('{"error":"upstream exploded"}');
    });
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: upstream.base });

    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(res.status).toBe(500);
    expect(res.headers.get("content-type")).toBe("application/json");
    expect(await res.text()).toBe('{"error":"upstream exploded"}');
  });

  it("maps an upstream 401 to 502 upstream_auth_failed", async () => {
    const upstream = await startUpstream((_req, res) => {
      res.writeHead(401, { "content-type": "application/json" });
      res.end('{"error":"bad upstream key"}');
    });
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: upstream.base });

    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(res.status).toBe(502);
    expect(errorOf(await jsonBody(res)).code).toBe("upstream_auth_failed");
  });

  it("maps a connect failure to 502 upstream_connect_failed", async () => {
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });

    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(res.status).toBe(502);
    expect(errorOf(await jsonBody(res)).code).toBe("upstream_connect_failed");
  });

  it("aborts the upstream call when the client disconnects", async () => {
    const { promise: aborted, resolve: markAborted } = Promise.withResolvers<void>();
    const fakeFetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      const signal = init?.signal;
      if (signal?.aborted) markAborted();
      else signal?.addEventListener("abort", () => markAborted(), { once: true });
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(": open\n\n"));
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }) as typeof fetch;
    const { quota } = fakeQuota();
    const proxy = await startProxy({ quota, upstreamBase: "http://upstream.invalid", fetch: fakeFetch });

    const controller = new AbortController();
    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" }, controller.signal);
    expect(res.status).toBe(200);
    controller.abort();

    await aborted;
  });
});

describe("opencode admission and quota gates", () => {
  it("returns 409 per_ip after two active requests from one source", async () => {
    const upstream = await startUpstream((_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(": open\n\n");
    });
    const { quota } = fakeQuota();
    const proxy = await startProxy({
      quota,
      upstreamBase: upstream.base,
      sourceAddress: () => "198.51.100.9",
    });

    const first = new AbortController();
    const second = new AbortController();
    const request = (signal: AbortSignal) =>
      postChat(proxy, chatBody(), { "x-opencode-session": "s" }, signal);
    const [r1, r2] = await Promise.all([request(first.signal), request(second.signal)]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);

    const third = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(third.status).toBe(409);
    const body = await jsonBody(third);
    expect(errorOf(body).code).toBe("concurrency_limit");
    expect(errorOf(body).reason).toBe("per_ip");
    expect(third.headers.get("retry-after")).toBe("1");

    first.abort();
    second.abort();
    await r1.body?.cancel().catch(() => undefined);
    await r2.body?.cancel().catch(() => undefined);
  });

  it("applies the per-IP cap to loopback without an exemption", async () => {
    const upstream = await startUpstream((_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(": open\n\n");
    });
    const { quota } = fakeQuota();
    const proxy = await startProxy({
      quota,
      upstreamBase: upstream.base,
      sourceAddress: () => "127.0.0.1",
    });

    const first = new AbortController();
    const second = new AbortController();
    const [r1, r2] = await Promise.all([
      postChat(proxy, chatBody(), { "x-opencode-session": "s" }, first.signal),
      postChat(proxy, chatBody(), { "x-opencode-session": "s" }, second.signal),
    ]);
    expect([r1.status, r2.status]).toEqual([200, 200]);

    const third = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(third.status).toBe(409);
    expect(errorOf(await jsonBody(third)).reason).toBe("per_ip");

    first.abort();
    second.abort();
    await r1.body?.cancel().catch(() => undefined);
    await r2.body?.cancel().catch(() => undefined);
  });

  it("returns 409 global when five requests are active across sources", async () => {
    const upstream = await startUpstream((_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(": open\n\n");
    });
    const { quota } = fakeQuota();
    let index = 0;
    const proxy = await startProxy({
      quota,
      upstreamBase: upstream.base,
      sourceAddress: () => `198.51.100.${(index += 1)}`,
    });

    const controllers: AbortController[] = [];
    const responses: Response[] = [];
    for (let i = 0; i < 5; i += 1) {
      const controller = new AbortController();
      controllers.push(controller);
      responses.push(
        await postChat(proxy, chatBody(), { "x-opencode-session": "s" }, controller.signal),
      );
    }
    expect(responses.map((res) => res.status)).toEqual([200, 200, 200, 200, 200]);

    const sixth = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(sixth.status).toBe(409);
    expect(errorOf(await jsonBody(sixth)).reason).toBe("global");

    for (const controller of controllers) controller.abort();
    for (const res of responses) await res.body?.cancel().catch(() => undefined);
  });

  it("serves quota denials with their code and Retry-After", async () => {
    const cases: { denial: OpencodeQuotaDenial; status: number; retry: string }[] = [
      { denial: { code: "quota_rolling", retryAfterSeconds: 42 }, status: 429, retry: "42" },
      { denial: { code: "quota_weekly", retryAfterSeconds: 7 }, status: 429, retry: "7" },
      { denial: { code: "quota_monthly", retryAfterSeconds: 9 }, status: 429, retry: "9" },
      { denial: { code: "quota_unavailable", retryAfterSeconds: 5 }, status: 503, retry: "5" },
    ];

    for (const testCase of cases) {
      const { quota } = fakeQuota(testCase.denial);
      const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });
      const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
      expect(res.status).toBe(testCase.status);
      expect(res.headers.get("retry-after")).toBe(testCase.retry);
      expect(errorOf(await jsonBody(res)).code).toBe(testCase.denial.code);
    }
  });

  it("serves peak denial with resetsAt and local time", async () => {
    const denial: OpencodeQuotaDenial = {
      code: "peak_hours",
      retryAfterSeconds: 120,
      resetsAt: "2026-12-07T04:00:00.000Z",
      localTime: "12/7/2026, 4:00:00 AM",
    };
    const { quota } = fakeQuota(denial);
    const proxy = await startProxy({ quota, upstreamBase: "http://127.0.0.1:1" });

    const res = await postChat(proxy, chatBody(), { "x-opencode-session": "s" });
    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBe("120");
    const error = errorOf(await jsonBody(res));
    expect(error.code).toBe("peak_hours");
    expect(error.type).toBe("rate_limit_error");
    expect(error.resetsAt).toBe("2026-12-07T04:00:00.000Z");
    expect(error.localTime).toBe("12/7/2026, 4:00:00 AM");
  });
});
