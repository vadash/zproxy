import { describe, it, expect, vi, afterEach } from "vitest";
import {
  createServer,
  request as httpRequest,
  type ClientRequest,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createZcodeProxyServer, type ZcodeProxyOptions } from "../../src/zcode-server";
import { createSourceAllowList } from "../../src/source-allowlist";
import { UUID_RE } from "../../src/uuid";
import {
  HANDSHAKE_URL,
  GATE_CONFIG_URL,
  enc,
  makeKeyPair,
  makePrivateCipher,
  makeProjectAccessToken,
  randomHex,
} from "../helpers/zcode-signing";
/**
 * Base of the fake gateway this file serves locally; assigned by mockFetch
 * (the proxy reaches the gateway over the node HTTP client, not fetch).
 */
let GATEWAY_BASE: string;

/** Resolves once the fake gateway of the current test is listening. */
let gatewayBaseReady: Promise<void> | null = null;

// Captured at module load, before any test installs a fetch mock.
const realFetchRef = globalThis.fetch;

/** Client key every test request presents unless a test overrides it. */
const CLIENT_KEY = "test-client-key-0123456789";

/**
 * Default server-held upstream credential. Signing tests pass a unique
 * upstreamKey so the module-level signing, gate, and bypass caches cannot
 * leak between tests; this default covers the unsigned and admission paths.
 */
const DEFAULT_UPSTREAM_KEY = "default-upstream.sEcret";

interface UpstreamCall {
  url: string;
  method: string;
  headers: Headers;
  /** Body as the gateway would read it; reading it also drains the stream. */
  body: string;
}

/**
 * Upstream headers that would leak inbound session identity: every
 * session-named header except x-session-id and the ZCode identity header.
 */
function leakedSessionHeaders(h: Headers): string[] {
  return [...h.keys()].filter(
    (name) =>
      name.includes("session") && name !== "x-session-id" && name !== "x-zcode-session-type",
  );
}

/**
 * Raw chunked POST to the local proxy, in two writes: the shape a harness
 * that streams a request body produces (no content-length).
 */
function chunkedPost(
  url: string,
  headers: Record<string, string>,
  body: string,
): Promise<{ status: number; text: string }> {
  const { promise, resolve, reject } = Promise.withResolvers<{
    status: number;
    text: string;
  }>();
  const target = new URL(url);
  const req = httpRequest(
    {
      hostname: target.hostname,
      port: target.port,
      path: `${target.pathname}${target.search}`,
      method: "POST",
      headers: { ...headers, "transfer-encoding": "chunked" },
    },
    (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        text += chunk;
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
    },
  );
  req.on("error", reject);
  // Split across two chunks: the proxy must still stream it through.
  req.write(body.slice(0, 6));
  req.write(body.slice(6));
  req.end();
  return promise;
}

interface OpenPost {
  request: ClientRequest;
  response: Promise<IncomingMessage>;
}

function openPost(
  baseUrl: string,
  credential: string = CLIENT_KEY,
  options: {
    path?: string;
    localPort?: number;
    headers?: Record<string, string>;
    body?: string | null;
  } = {},
): OpenPost {
  const target = new URL(baseUrl);
  const { promise, resolve, reject } = Promise.withResolvers<IncomingMessage>();
  const request = httpRequest(
    {
      hostname: target.hostname,
      port: target.port,
      path: options.path ?? "/v1/messages",
      method: "POST",
      agent: false,
      ...(options.localPort === undefined ? {} : { localPort: options.localPort }),
      headers: {
        "x-api-key": credential,
        "content-type": "application/json",
        ...options.headers,
      },
    },
    resolve,
  );
  request.on("error", reject);
  void promise.catch(() => {});
  if (options.body !== null) request.end(options.body ?? "{}");
  return { request, response: promise };
}

function readResponse(
  response: IncomingMessage,
): Promise<{ status: number; text: string }> {
  const { promise, resolve, reject } = Promise.withResolvers<{
    status: number;
    text: string;
  }>();
  let text = "";
  response.setEncoding("utf8");
  response.on("data", (chunk: string) => {
    text += chunk;
  });
  response.on("end", () => resolve({ status: response.statusCode ?? 0, text }));
  response.on("aborted", () => reject(new Error("response aborted")));
  response.on("error", reject);
  return promise;
}

async function expectBusy(
  response: Promise<IncomingMessage>,
  unexpectedUpstream: Promise<void>,
): Promise<void> {
  const result = await Promise.race([
    response.then((value) => ({ kind: "response" as const, value })),
    unexpectedUpstream.then(() => ({ kind: "upstream" as const })),
  ]);
  if (result.kind === "upstream") throw new Error("expected 429, but request reached upstream");
  expect(result.value.statusCode).toBe(429);
  expect(result.value.headers["retry-after"]).toBe("1");
  await readResponse(result.value);
}

interface DeferredReply {
  response: Response;
  started: Promise<void>;
  begin(): void;
  send(text: string): void;
  close(): void;
  fail(error: Error): void;
}

function deferredReply(): DeferredReply {
  const started = Promise.withResolvers<void>();
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const body = new ReadableStream<Uint8Array>({
    start(value) {
      controller = value;
    },
  });
  return {
    response: new Response(body, {
      status: 200,
      headers: {
        "content-type": "application/json",
        "x-zproxy-test-flush-headers": "1",
      },
    }),
    started: started.promise,
    begin: started.resolve,
    send(text: string) {
      controller.enqueue(enc(text));
    },
    close() {
      controller.close();
    },
    fail(error: Error) {
      controller.error(error);
    },
  };
}

function serveReplies(replies: DeferredReply[]) {
  return (calls: UpstreamCall[]) => {
    const reply = replies[calls.length - 1];
    reply.begin();
    return reply.response;
  };
}

function bufferedMessage(text = "ok"): string {
  return JSON.stringify({
    id: "msg_limiter",
    type: "message",
    role: "assistant",
    model: "glm-4.7",
    content: [{ type: "text", text }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: { input_tokens: 1, output_tokens: 1 },
  });
}

const disabledGate = () =>
  Response.json({ code: 0, data: { codingPlanSignature: { enable: false } } });

/**
 * Mocks the gate config endpoint (enabled by default) and the handshake, and
 * serves the gateway from a real loopback HTTP server: the proxy calls the
 * gateway over the node HTTP client, which no fetch stub can intercept.
 * Handler callbacks receive the accumulated upstream call list and return
 * the Response to serve. Unique credentials per test keep the module-level
 * signing-key cache isolated. privateCipherByCredential overrides the
 * handshake reply per credential for tests that sign with several keys.
 */
function mockFetch(
  privateCipher: string | null,
  gatewayHandler: (calls: UpstreamCall[]) => Response,
  privateCipherByCredential?: ReadonlyMap<string, string>,
  gateHandler: (calls: UpstreamCall[]) => Response = () =>
    Response.json({ code: 0, data: { codingPlanSignature: { enable: true } } }),
) {
  const realFetch = globalThis.fetch;
  const gatewayCalls: UpstreamCall[] = [];
  const handshakeCalls: { authorization: string | null; body: Record<string, unknown> }[] = [];
  const gateCalls: UpstreamCall[] = [];

  const gateway = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      gatewayCalls.push({
        url: `${GATEWAY_BASE}${req.url ?? ""}`,
        method: req.method ?? "GET",
        // Snapshot at send time: the server re-signs or strips the same
        // Headers instance across retry attempts.
        headers: new Headers(
          Object.entries(req.headers).map(([name, value]) => [
            name,
            Array.isArray(value) ? value.join(", ") : (value ?? ""),
          ]),
        ),
        // A retry that replays the buffered body sends the same bytes again.
        body: Buffer.concat(chunks).toString("utf8"),
      });
      const reply = gatewayHandler(gatewayCalls);
      res.on("error", () => {});
      res.writeHead(reply.status, Object.fromEntries(reply.headers));
      if (reply.headers.get("x-zproxy-test-flush-headers") === "1") res.flushHeaders();
      const reader = reply.body?.getReader();
      if (!reader) {
        res.end();
        return;
      }
      void (async () => {
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) {
              res.end();
              return;
            }
            if (value) res.write(value);
          }
        } catch {
          // A body that errors stands for the peer vanishing mid-stream:
          // drop the socket, so the proxy sees the upstream stream fail.
          res.destroy();
        }
      })();
    });
  });
  servers.push(gateway);
  gatewayBaseReady = new Promise<void>((resolve) => gateway.listen(0, "127.0.0.1", resolve)).then(
    () => {
      const addr = gateway.address();
      if (typeof addr === "string" || addr === null) throw new Error("no port");
      GATEWAY_BASE = `http://127.0.0.1:${addr.port}`;
    },
  );

  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input as string;
    // The test client itself fetches the local server over loopback.
    if (url.startsWith("http://127.0.0.1:")) return realFetch(input, init);
    if (url === HANDSHAKE_URL) {
      // The handshake authenticates with the raw credential, no Bearer prefix.
      const authorization = new Headers(init?.headers).get("Authorization");
      handshakeCalls.push({
        authorization,
        body: JSON.parse(String(init?.body)) as Record<string, unknown>,
      });
      return Response.json({
        code: 200,
        data: {
          privateCipher:
            privateCipherByCredential?.get(authorization ?? "") ?? privateCipher,
        },
      });
    }
    if (url === GATE_CONFIG_URL) {
      const headers = init?.headers;
      gateCalls.push({
        url,
        method: init?.method ?? "GET",
        // Snapshot at send time: the server re-signs or strips the same
        // Headers instance across retry attempts.
        headers: new Headers(
          headers instanceof Headers
            ? headers
            : (headers as Record<string, string>),
        ),
      });
      return gateHandler(gateCalls);
    }
    throw new Error(`unexpected fetch to ${url}`);
  });
  return { gatewayCalls, handshakeCalls, gateCalls };
}

const servers: HttpServer[] = [];

async function startServer(
  options?: ZcodeProxyOptions,
  hooks: {
    sourceAddresses?: ReadonlyMap<number, string>;
    onRequest?: (request: IncomingMessage, response: ServerResponse) => void;
  } = {},
): Promise<string> {
  // The proxy needs the fake gateway's address, so wait for its listener.
  await gatewayBaseReady;
  const server = createZcodeProxyServer(GATEWAY_BASE, {
    clientKey: CLIENT_KEY,
    upstreamKey: DEFAULT_UPSTREAM_KEY,
    allowList: createSourceAllowList(),
    ...options,
  });
  if (hooks.sourceAddresses) {
    server.prependListener("connection", (socket) => {
      const sourceAddress = hooks.sourceAddresses?.get(socket.remotePort);
      if (sourceAddress) {
        Object.defineProperty(socket, "remoteAddress", { value: sourceAddress });
      }
    });
  }
  if (hooks.onRequest) {
    server.prependListener("request", (request, response) => {
      hooks.onRequest?.(request, response);
    });
  }
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  servers.push(server);
  const addr = server.address();
  if (typeof addr === "string" || addr === null) throw new Error("no port");
  return `http://127.0.0.1:${addr.port}`;
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (s) =>
        new Promise<void>((resolve) => {
          // Keep-alive sockets would hold close() open: the gateway and the
          // proxy are both talked to by pooled agents.
          s.closeAllConnections();
          s.close(() => resolve());
        }),
    ),
  );
  gatewayBaseReady = null;
  vi.restoreAllMocks();
});

describe("zcode proxy server", () => {
  it("signs and forwards the request, streaming the response back", async () => {
    const apiKeyId = `srv${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const sseBody =
      'event: message_start\ndata: {"type":"message_start"}\n\n' +
      'event: content_block_delta\ndata: {"type":"content_block_delta"}\n\n';
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      new Response(sseBody, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: {
        "x-api-key": CLIENT_KEY,
        "content-type": "application/json",
        "user-agent": "harness-junk/1.0",
      },
      body: '{"model":"glm-4.7","messages":[{"role":"user","content":"hi"}]}',
    });

    expect(clientRes.status).toBe(200);
    expect(clientRes.headers.get("content-type")).toBe("text/event-stream");
    expect(await clientRes.text()).toBe(sseBody);

    // Upstream: gateway URL, full identity + signing headers, credential as
    // the gateway API key (a coding-plan key or a project-access token).
    expect(gatewayCalls).toHaveLength(1);
    const call = gatewayCalls[0];
    expect(call.url).toBe(`${GATEWAY_BASE}/v1/messages`);
    expect(call.method).toBe("POST");
    expect(call.headers.get("x-app-id")).toBe("zcode");
    expect(call.headers.get("x-api-key")).toBe(upstreamKey);
    // Identity shaping derives Bearer auth from the credential it was given.
    expect(call.headers.get("authorization")).toBe(`Bearer ${upstreamKey}`);
    // Harness identity headers are replaced, not forwarded.
    expect(call.headers.get("user-agent")).toMatch(/^ZCode\//);
    expect(call.headers.get("user-agent")).not.toBe("harness-junk/1.0");
    // The node client derives the host header from the gateway target.
    expect(call.headers.get("host")).toBe(new URL(GATEWAY_BASE).host);
    for (const name of ["x-client-ts", "x-client-nonce", "x-client-pow", "x-client-sig"]) {
      expect(call.headers.get(name)).toBeTruthy();
    }
    expect(call.headers.get("x-session-id")).toMatch(UUID_RE);
  });

  it("accepts a project-access token and handshakes on the accessToken field", async () => {
    const apiKeyId = `srvjwt${randomHex(4)}`;
    const token = makeProjectAccessToken(apiKeyId);
    const keyPair = await makeKeyPair();
    // The token is the HKDF input for a project-access credential.
    const privateCipher = await makePrivateCipher(apiKeyId, token, keyPair);
    const sseBody = 'event: message_start\ndata: {"type":"message_start"}\n\n';
    const { gatewayCalls, handshakeCalls } = mockFetch(privateCipher, () =>
      new Response(sseBody, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      }),
    );

    const baseUrl = await startServer({ upstreamKey: token });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: '{"model":"glm-4.7","messages":[{"role":"user","content":"hi"}]}',
    });

    expect(clientRes.status).toBe(200);
    expect(await clientRes.text()).toBe(sseBody);
    // The token travels verbatim as the handshake credential, and the
    // handshake body names it with accessToken, not apiKey.
    expect(handshakeCalls).toHaveLength(1);
    expect(handshakeCalls[0].authorization).toBe(token);
    expect(handshakeCalls[0].body.accessToken).toBe(token);
    expect(handshakeCalls[0].body.apiKey).toBeUndefined();
    // The gateway receives the token itself, never a derived credential.
    expect(gatewayCalls[0].headers.get("x-api-key")).toBe(token);
    expect(gatewayCalls[0].headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(gatewayCalls[0].headers.get("x-client-sig")).toBeTruthy();
  });

  it("rejects a missing or wrong client key with 401", async () => {
    const baseUrl = await startServer();
    const upstreamUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = input as string;
      if (url.startsWith("http://127.0.0.1:")) return realFetchRef(input, init);
      upstreamUrls.push(url);
      throw new Error(`unexpected fetch to ${url}`);
    });

    const missing = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(missing.status).toBe(401);
    expect(await missing.json()).toEqual({ error: "missing or invalid ZPROXY_KEY" });

    const wrong = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": "wrong-client-key", "content-type": "application/json" },
      body: "{}",
    });
    expect(wrong.status).toBe(401);
    expect(await wrong.json()).toEqual({ error: "missing or invalid ZPROXY_KEY" });
    expect(upstreamUrls).toEqual([]);
  });

  it("throws at startup for a malformed upstream key", () => {
    expect(() =>
      createZcodeProxyServer("http://127.0.0.1:1", {
        clientKey: CLIENT_KEY,
        upstreamKey: "no-dot",
        allowList: createSourceAllowList(),
      }),
    ).toThrow(/malformed/);
  });

  it("rejects a disallowed source with a valid client key before authentication", async () => {
    const { gatewayCalls } = mockFetch(null, () => Response.json({ ok: true }));
    const baseUrl = await startServer(undefined, {
      sourceAddresses: new Map([
        [43001, "203.0.113.10"],
        [43002, "203.0.113.10"],
      ]),
    });
    const validKey = await readResponse(
      await openPost(baseUrl, CLIENT_KEY, { localPort: 43001 }).response,
    );
    expect(validKey.status).toBe(403);
    expect(JSON.parse(validKey.text)).toEqual({ error: "source not allowed" });

    // A wrong key still gets 403, so the source check runs before auth.
    const wrongKey = await readResponse(
      await openPost(baseUrl, "wrong-client-key", { localPort: 43002 }).response,
    );
    expect(wrongKey.status).toBe(403);
    expect(JSON.parse(wrongKey.text)).toEqual({ error: "source not allowed" });
    expect(gatewayCalls).toEqual([]);
  });

  it("retries once with a fresh signing key after a gateway 401", async () => {
    const apiKeyId = `retry${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);

    const { gatewayCalls, handshakeCalls } = mockFetch(privateCipher, (calls) => {
      if (calls.length === 1) {
        return Response.json({ error: { message: "VERIFY_SIGNATURE_INVALID" } }, { status: 401 });
      }
      return new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const payload = JSON.stringify({
      model: "glm-4.7",
      messages: [{ role: "user", content: "hi" }],
    });
    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: payload,
    });

    expect(clientRes.status).toBe(200);
    expect(await clientRes.json()).toEqual({ ok: true });
    expect(gatewayCalls).toHaveLength(2);
    // The retry must re-send the same bytes: a spent request-body stream
    // arrived at the gateway empty and made undici fail the whole request.
    expect(gatewayCalls.map((c) => c.body)).toEqual([payload, payload]);
    // The 401 evicted the cached key, so the retry re-handshook.
    expect(handshakeCalls).toHaveLength(2);
  });

  it("replays a chunked request body on a retry", async () => {
    const apiKeyId = `chunked${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);

    const { gatewayCalls, handshakeCalls } = mockFetch(privateCipher, (calls) => {
      if (calls.length === 1) {
        return Response.json({ error: { message: "VERIFY_SIGNATURE_INVALID" } }, { status: 401 });
      }
      return new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const baseUrl = await startServer({ upstreamKey });
    // A streamed body arrives without content-length and must still be
    // buffered for the retry: the gateway answers a rejected request before
    // the body has finished arriving and drops the socket, so forwarding a
    // live stream fails at the transport layer and the client sees a 500
    // instead of the gateway's answer.
    const payload = '{"model":"glm-4.7"}';
    const answer = await chunkedPost(
      `${baseUrl}/v1/messages`,
      { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      payload,
    );

    expect(answer.status).toBe(200);
    expect(JSON.parse(answer.text)).toEqual({ ok: true });
    expect(gatewayCalls.map((c) => c.body)).toEqual([payload, payload]);
    expect(handshakeCalls).toHaveLength(2);
  });

  it("forwards a body over the replay cap once, without the gateway's 401", async () => {
    const apiKeyId = `big${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);

    const { gatewayCalls } = mockFetch(privateCipher, () =>
      Response.json({ error: { message: "VERIFY_APIKEY_EXPIRED" } }, { status: 401 }),
    );

    const baseUrl = await startServer({ upstreamKey });
    // Over the buffering cap: forwarded as the buffered prefix plus the live
    // remainder, so the gateway still gets every byte, but a retry would
    // re-send only the prefix. Known boundary: undici fails such a request at
    // the transport layer when the reply arrives while the body is still in
    // flight, so this body surfaces as a 500 instead of the gateway's 401.
    // Real harness traffic is far below the cap (300k-token context typical,
    // 500k hard maximum), so the case is documented, not chased.
    const payload = JSON.stringify({ model: "glm-4.7", pad: "x".repeat(8 * 1024 * 1024) });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: payload,
    });

    expect(clientRes.status).toBe(500);
    expect(gatewayCalls).toHaveLength(1);
    expect(gatewayCalls[0].body).toBe(payload);
    expect(gatewayCalls[0].body.length).toBeGreaterThan(8 * 1024 * 1024);
  });

  it("sends the request unsigned when the signing feature gate is disabled", async () => {
    const apiKeyId = `gateoff${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const { gatewayCalls, handshakeCalls } = mockFetch(
      null,
      () => new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } }),
      undefined,
      () => Response.json({ code: 0, data: { codingPlanSignature: { enable: false } } }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });

    // Still proxied, just unsigned: no x-client-* headers, no handshake.
    expect(clientRes.status).toBe(200);
    expect(await clientRes.json()).toEqual({ ok: true });
    expect(gatewayCalls).toHaveLength(1);
    for (const name of ["x-client-ts", "x-client-nonce", "x-client-pow", "x-client-sig"]) {
      expect(gatewayCalls[0].headers.get(name)).toBeNull();
    }
    expect(handshakeCalls).toHaveLength(0);
  });

  it("fails open unsigned on a gate error and re-consults the gate on the next request", async () => {
    const apiKeyId = `gateerr${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls, gateCalls } = mockFetch(
      privateCipher,
      () => new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } }),
      undefined,
      (calls) => {
        if (calls.length === 1) throw new Error("gate unreachable");
        return Response.json({ code: 0, data: { codingPlanSignature: { enable: true } } });
      },
    );

    const baseUrl = await startServer({ upstreamKey });
    const first = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });
    expect(first.status).toBe(200);
    expect(gatewayCalls[0].headers.get("x-client-sig")).toBeNull();

    // The error was not cached as "off": the next request re-consults the
    // gate, which now reports signing enabled.
    const second = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });
    expect(second.status).toBe(200);
    expect(gateCalls).toHaveLength(2);
    expect(gatewayCalls[1].headers.get("x-client-sig")).toBeTruthy();
  });

  it("caches an enabled gate decision so repeat requests skip the gate fetch", async () => {
    const apiKeyId = `gatecache${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls, gateCalls, handshakeCalls } = mockFetch(
      privateCipher,
      () => new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } }),
    );

    const baseUrl = await startServer({ upstreamKey });
    for (let i = 0; i < 2; i += 1) {
      const clientRes = await fetch(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
        body: "{}",
      });
      expect(clientRes.status).toBe(200);
    }

    expect(gatewayCalls).toHaveLength(2);
    expect(gateCalls).toHaveLength(1);
    expect(handshakeCalls).toHaveLength(1);
    expect(gatewayCalls[1].headers.get("x-client-sig")).toBeTruthy();
  });

  it("degrades to an unsigned request when the handshake fails", async () => {
    const apiKeyId = `hshakefail${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    // The gate enables signing, but the handshake yields no key material.
    const { gatewayCalls } = mockFetch(
      null,
      () => new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });

    expect(clientRes.status).toBe(200);
    expect(await clientRes.json()).toEqual({ ok: true });
    expect(gatewayCalls).toHaveLength(1);
    for (const name of ["x-client-ts", "x-client-nonce", "x-client-pow", "x-client-sig"]) {
      expect(gatewayCalls[0].headers.get(name)).toBeNull();
    }
  });

  it("retries once with a re-handshaked key on a VERIFY_SIGNATURE_INVALID 401", async () => {
    const apiKeyId = `verifyretry${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls, handshakeCalls } = mockFetch(privateCipher, (calls) => {
      if (calls.length === 1) {
        return Response.json({ msg: "VERIFY_SIGNATURE_INVALID" }, { status: 401 });
      }
      return new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } });
    });

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });

    expect(clientRes.status).toBe(200);
    expect(await clientRes.json()).toEqual({ ok: true });
    expect(gatewayCalls).toHaveLength(2);
    expect(handshakeCalls).toHaveLength(2);
    expect(gatewayCalls[0].headers.get("x-client-sig")).toBeTruthy();
    expect(gatewayCalls[1].headers.get("x-client-sig")).toBeTruthy();
  });

  it("trips a permanent unsigned bypass after a second consecutive VERIFY_* 401", async () => {
    const apiKeyId = `bypass${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls, handshakeCalls, gateCalls } = mockFetch(privateCipher, (calls) => {
      if (calls.length <= 2) {
        return Response.json({ error: { reason: "VERIFY_APIKEY_EXPIRED" } }, { status: 401 });
      }
      return new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } });
    });

    const baseUrl = await startServer({ upstreamKey });
    const send = () =>
      fetch(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
        body: "{}",
      });

    // First request: signed 401, re-handshaked retry also VERIFY_* -> bypass
    // tripped and one last unsigned attempt decides the response.
    const first = await send();
    expect(first.status).toBe(200);
    expect(gatewayCalls).toHaveLength(3);
    expect(handshakeCalls).toHaveLength(2);
    expect(gatewayCalls[0].headers.get("x-client-sig")).toBeTruthy();
    expect(gatewayCalls[1].headers.get("x-client-sig")).toBeTruthy();
    expect(gatewayCalls[2].headers.get("x-client-sig")).toBeNull();

    // Subsequent requests skip handshake and gate entirely.
    const second = await send();
    expect(second.status).toBe(200);
    expect(gatewayCalls).toHaveLength(4);
    expect(handshakeCalls).toHaveLength(2);
    expect(gateCalls).toHaveLength(1);
    expect(gatewayCalls[3].headers.get("x-client-sig")).toBeNull();
  });

  it("surfaces a non-VERIFY 401 after the legacy retry instead of masking it", async () => {
    const apiKeyId = `plain401${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls, handshakeCalls } = mockFetch(privateCipher, () =>
      Response.json({ msg: "INVALID_API_KEY" }, { status: 401 }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });

    expect(clientRes.status).toBe(401);
    expect(await clientRes.json()).toEqual({ msg: "INVALID_API_KEY" });
    // Legacy evict-and-retry-once still applies, both attempts signed.
    expect(gatewayCalls).toHaveLength(2);
    expect(handshakeCalls).toHaveLength(2);
    expect(gatewayCalls[0].headers.get("x-client-sig")).toBeTruthy();
    expect(gatewayCalls[1].headers.get("x-client-sig")).toBeTruthy();
  });

  it("does not crash when the upstream stream errors mid-response", async () => {
    const apiKeyId = `abort${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);

    // Deterministic mid-stream abort: the first pull delivers a chunk; the
    // second pull holds until the client has the response, then errors the
    // body — undici terminating the fetch when the TLS peer vanishes, as in
    // the real-world crash.
    const { promise: clientHasResponse, resolve: releaseAbort } =
      Promise.withResolvers<void>();
    let pulls = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls += 1;
        if (pulls === 1) {
          controller.enqueue(enc("event: message_start\n"));
          return;
        }
        return clientHasResponse.then(() =>
          controller.error(new TypeError("terminated")),
        );
      },
    });
    mockFetch(privateCipher, (calls) => {
      if (calls.length === 1) {
        return new Response(body, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      }
      // Post-abort retry gets a clean upstream.
      return new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });
    expect(clientRes.status).toBe(200);
    // Client holds the response; release the upstream abort now.
    releaseAbort();
    // The response is truncated, not fatal: reading it rejects, and the
    // server process survives (pre-fix this was an unhandled 'error' crash).
    await expect(clientRes.text()).rejects.toThrow();
    // Server still serves new requests after the aborted stream.
    const retry = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: "{}",
    });
    expect(retry.status).toBe(200);
    expect(await retry.json()).toEqual({ ok: true });
  });

  it("reuses one upstream session per inbound x-claude-code-session-id", async () => {
    const apiKeyId = `sess${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const sessionId = crypto.randomUUID();
    for (let i = 0; i < 2; i += 1) {
      const res = await fetch(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: {
          "x-api-key": CLIENT_KEY,
          "content-type": "application/json",
          "x-claude-code-session-id": sessionId,
        },
        body: "{}",
      });
      expect(res.status).toBe(200);
      await res.text();
    }

    expect(gatewayCalls).toHaveLength(2);
    // Same inbound session id, same upstream session — verbatim.
    expect(gatewayCalls[0].headers.get("x-session-id")).toBe(sessionId);
    expect(gatewayCalls[1].headers.get("x-session-id")).toBe(sessionId);
    // Identity is replaced wholesale: no inbound session header may leak.
    expect(leakedSessionHeaders(gatewayCalls[0].headers)).toEqual([]);
  });

  it("derives a stable session UUID from a non-UUID session value", async () => {
    const apiKeyId = `deriv${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const baseUrl = await startServer({ upstreamKey });
    for (let i = 0; i < 2; i += 1) {
      const res = await fetch(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: {
          "x-api-key": CLIENT_KEY,
          "content-type": "application/json",
          "x-claude-code-session-id": "my-session-1",
        },
        body: "{}",
      });
      expect(res.status).toBe(200);
      await res.text();
    }

    expect(gatewayCalls).toHaveLength(2);
    // The non-UUID value maps to one stable UUID for every request.
    const [first, second] = gatewayCalls.map((call) => call.headers.get("x-session-id"));
    expect(first).toMatch(UUID_RE);
    expect(first).not.toBe("my-session-1");
    expect(second).toBe(first);
    expect(leakedSessionHeaders(gatewayCalls[1].headers)).toEqual([]);
  });

  it("derives one deterministic session per client source without session headers", async () => {
    const apiKeyId = `stick${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const prevTtl = process.env.ZCODE_SESSION_TTL_MS;
    try {
      const baseUrl = await startServer({ upstreamKey }, {
        sourceAddresses: new Map([
          [43101, "127.0.0.2"],
          [43103, "127.0.0.2"],
          [43104, "127.0.0.2"],
          [43102, "127.0.0.3"],
        ]),
      });
      const send = async (localPort: number) => {
        const answer = await readResponse(
          await openPost(baseUrl, CLIENT_KEY, { localPort }).response,
        );
        expect(answer.status).toBe(200);
      };

      await send(43101);
      await send(43103);
      await send(43102);

      expect(gatewayCalls).toHaveLength(3);
      const sessionA = gatewayCalls[0].headers.get("x-session-id")!;
      expect(sessionA).toMatch(UUID_RE);
      // No session header: the same source address + upstream key keeps one session…
      expect(gatewayCalls[1].headers.get("x-session-id")).toBe(sessionA);
      // …while a different source address gets a different session.
      expect(gatewayCalls[2].headers.get("x-session-id")).not.toBe(sessionA);

      // The identity is deterministic, not TTL-based: even a zero TTL must
      // not rotate a long-idle chat's upstream session away from its cache.
      process.env.ZCODE_SESSION_TTL_MS = "0";
      await send(43104);
      expect(gatewayCalls[3].headers.get("x-session-id")).toBe(sessionA);
    } finally {
      if (prevTtl === undefined) delete process.env.ZCODE_SESSION_TTL_MS;
      else process.env.ZCODE_SESSION_TTL_MS = prevTtl;
    }
  });

  it("buffered route rewrites stream off and replays the whole reply as SSE", async () => {
    const apiKeyId = `buf${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const reply = {
      id: "msg_buffered",
      type: "message",
      role: "assistant",
      model: "glm-4.7",
      content: [
        { type: "thinking", thinking: "weigh it", signature: "sig-abc" },
        { type: "text", text: "ok" },
        { type: "tool_use", id: "toolu_1", name: "read", input: { path: "a.ts" } },
      ],
      stop_reason: "tool_use",
      stop_sequence: null,
      usage: { input_tokens: 11, output_tokens: 22 },
    };
    const { gatewayCalls } = mockFetch(privateCipher, () => Response.json(reply));

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
    });

    expect(clientRes.status).toBe(200);
    expect(clientRes.headers.get("content-type")).toBe("text/event-stream");
    // The slug is stripped and the upstream call is rewritten to non-stream.
    expect(gatewayCalls).toHaveLength(1);
    expect(gatewayCalls[0].url).toBe(`${GATEWAY_BASE}/v1/messages`);
    expect(JSON.parse(gatewayCalls[0].body)).toEqual({
      model: "glm-4.7",
      stream: false,
      messages: [],
    });

    const sse = await clientRes.text();
    const events = sse
      .split("\n\n")
      .filter((frame) => frame.length > 0)
      .map((frame) => {
        const [eventLine, dataLine] = frame.split("\n");
        return {
          event: eventLine.slice("event: ".length),
          data: JSON.parse(dataLine.slice("data: ".length)) as Record<string, unknown>,
        };
      });
    expect(events.map((frame) => frame.event)).toEqual([
      "message_start",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "message_delta",
      "message_stop",
    ]);
    expect(events[0].data).toMatchObject({
      message: { id: "msg_buffered", content: [], usage: { input_tokens: 11, output_tokens: 0 } },
    });
    expect(events[2].data).toEqual({
      type: "content_block_delta",
      index: 0,
      delta: { type: "signature_delta", signature: "sig-abc" },
    });
    expect(events[5].data).toEqual({
      type: "content_block_delta",
      index: 1,
      delta: { type: "text_delta", text: "ok" },
    });
    expect(events[7].data).toEqual({
      type: "content_block_start",
      index: 2,
      content_block: { type: "tool_use", id: "toolu_1", name: "read", input: {} },
    });
    expect(events[8].data).toEqual({
      type: "content_block_delta",
      index: 2,
      delta: { type: "input_json_delta", partial_json: '{"path":"a.ts"}' },
    });
    expect(events[10].data).toEqual({
      type: "message_delta",
      delta: { stop_reason: "tool_use", stop_sequence: null },
      usage: { output_tokens: 22 },
    });
    expect(events[11].data).toEqual({ type: "message_stop" });
    // No keepalive: the reply arrived before the headers were committed.
    expect(events.some((frame) => frame.event === "ping")).toBe(false);
  });

  it("buffered route fails a turn whose reply billed no image tokens", async () => {
    const apiKeyId = `bufdrop${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    // Three image blocks warrant at least 3000 input tokens; 45 means the
    // gateway answered the text alone and never saw them.
    const reply = {
      id: "msg_dropped",
      type: "message",
      role: "assistant",
      model: "glm-4.7",
      content: [{ type: "text", text: "an answer that never saw the images" }],
      stop_reason: "end_turn",
      stop_sequence: null,
      usage: { input_tokens: 45, output_tokens: 6 },
    };
    mockFetch(privateCipher, () => Response.json(reply));

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({
        model: "glm-4.7",
        stream: true,
        messages: [
          {
            role: "user",
            content: [
              { type: "image", source: { type: "base64", data: "a" } },
              { type: "image", source: { type: "base64", data: "b" } },
              { type: "image", source: { type: "base64", data: "c" } },
            ],
          },
        ],
      }),
    });

    expect(clientRes.status).toBe(502);
    const body = await clientRes.text();
    expect(body).toContain("45 input tokens");
    expect(body).toContain("3 images");
    // Never a synthesized turn: the harness would treat it as a real answer.
    expect(body).not.toContain("event: message_start");
  });

  it("buffered route reports an imageless reply in-stream once committed", async () => {
    const apiKeyId = `bufdropss${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const reply = {
      id: "msg_dropped_late",
      type: "message",
      role: "assistant",
      model: "glm-4.7",
      content: [{ type: "text", text: "an answer that never saw the images" }],
      stop_reason: "end_turn",
      stop_sequence: null,
      usage: { input_tokens: 45, output_tokens: 6 },
    };
    const { promise: release, resolve: releaseBody } = Promise.withResolvers<void>();
    const body = new ReadableStream<Uint8Array>({
      async start(controller) {
        await release;
        controller.enqueue(enc(JSON.stringify(reply)));
        controller.close();
      },
    });
    mockFetch(privateCipher, () =>
      new Response(body, { status: 200, headers: { "content-type": "application/json" } }),
    );

    const baseUrl = await startServer({ pingHoldMs: 30, pingIntervalMs: 20, upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({
        model: "glm-4.7",
        stream: true,
        messages: [
          {
            role: "user",
            content: [
              { type: "image", source: { type: "base64", data: "a" } },
              { type: "image", source: { type: "base64", data: "b" } },
              { type: "image", source: { type: "base64", data: "c" } },
            ],
          },
        ],
      }),
    });
    // The ping already committed the SSE headers while the gateway generated.
    expect(clientRes.status).toBe(200);
    expect(clientRes.headers.get("content-type")).toBe("text/event-stream");
    releaseBody();

    const sse = await clientRes.text();
    expect(sse).toContain("event: ping");
    expect(sse).toContain("event: error");
    expect(sse).toContain("45 input tokens");
    expect(sse).toContain("3 images");
    expect(sse).not.toContain("event: message_start");
  });

  it("buffered route keeps an upstream error a plain HTTP status", async () => {
    const apiKeyId = `buf429${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const errorBody = {
      type: "error",
      error: { type: "rate_limit_error", message: "slow down" },
    };
    mockFetch(privateCipher, () => Response.json(errorBody, { status: 429 }));

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
    });

    // Nothing was committed to SSE, so the harness sees the gateway's status
    // and can retry the turn cleanly.
    expect(clientRes.status).toBe(429);
    expect(clientRes.headers.get("content-type")).toContain("application/json");
    expect(await clientRes.json()).toEqual(errorBody);
  });

  it("buffered route only rewrites the messages call and strips the slug elsewhere", async () => {
    const apiKeyId = `bufpath${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls } = mockFetch(privateCipher, () => Response.json({ ok: true }));

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages/count_tokens`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: '{"model":"glm-4.7","stream":true}',
    });

    expect(clientRes.status).toBe(200);
    expect(await clientRes.json()).toEqual({ ok: true });
    expect(gatewayCalls[0].url).toBe(`${GATEWAY_BASE}/v1/messages/count_tokens`);
    // Other paths pass through untouched, stream flag included.
    expect(gatewayCalls[0].body).toBe('{"model":"glm-4.7","stream":true}');
  });

  it("buffered route keeps the beta query string it was called with", async () => {
    const apiKeyId = `bufbeta${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      Response.json({
        id: "msg_beta",
        type: "message",
        role: "assistant",
        model: "glm-4.7",
        content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 1, output_tokens: 1 },
      }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages?beta=true`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
    });

    expect(clientRes.status).toBe(200);
    expect(await clientRes.text()).toContain("event: message_stop");
    // The harness's beta path must reach the gateway intact, with the slug
    // stripped and the stream flag rewritten.
    expect(gatewayCalls[0].url).toBe(`${GATEWAY_BASE}/v1/messages?beta=true`);
    expect(JSON.parse(gatewayCalls[0].body)).toMatchObject({ stream: false });
  });

  it("buffered route returns JSON when the caller did not ask for SSE", async () => {
    const apiKeyId = `bufjson${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const reply = {
      id: "msg_plain",
      type: "message",
      role: "assistant",
      model: "glm-4.7",
      content: [{ type: "text", text: "ok" }],
      stop_reason: "end_turn",
      stop_sequence: null,
      usage: { input_tokens: 1, output_tokens: 2 },
    };
    const { gatewayCalls } = mockFetch(privateCipher, () => Response.json(reply));

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "glm-4.7", stream: false, messages: [] }),
    });

    expect(clientRes.status).toBe(200);
    expect(clientRes.headers.get("content-type")).toContain("application/json");
    expect(await clientRes.json()).toEqual(reply);
    expect(JSON.parse(gatewayCalls[0].body)).toMatchObject({ stream: false });
  });

  it("buffered route pings while the gateway generates and replays the reply once", async () => {
    const apiKeyId = `bufslow${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const reply = {
      id: "msg_slow",
      type: "message",
      role: "assistant",
      model: "glm-4.7",
      content: [{ type: "text", text: "late" }],
      stop_reason: "end_turn",
      stop_sequence: null,
      usage: { input_tokens: 2, output_tokens: 3 },
    };
    // The gateway holds the whole reply, as a non-stream call does while the
    // model is generating; the proxy must keep the response alive meanwhile.
    const { promise: release, resolve: releaseBody } = Promise.withResolvers<void>();
    const body = new ReadableStream<Uint8Array>({
      async start(controller) {
        await release;
        controller.enqueue(enc(JSON.stringify(reply)));
        controller.close();
      },
    });
    mockFetch(privateCipher, () =>
      new Response(body, { status: 200, headers: { "content-type": "application/json" } }),
    );

    const baseUrl = await startServer({ pingHoldMs: 30, pingIntervalMs: 20, upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
    });
    // Headers can only be here because the ping committed them: the reply
    // body has not been released yet.
    expect(clientRes.status).toBe(200);
    expect(clientRes.headers.get("content-type")).toBe("text/event-stream");
    releaseBody();

    const sse = await clientRes.text();
    expect(sse.startsWith("event: ping")).toBe(true);
    expect(sse.match(/event: message_start/g)).toHaveLength(1);
    expect(sse.match(/event: message_stop/g)).toHaveLength(1);
    // Every keepalive precedes the replayed message.
    expect(sse.indexOf("event: message_start")).toBeGreaterThan(sse.lastIndexOf("event: ping"));
  });

  it("buffered route reports a late gateway failure in-stream once committed", async () => {
    const apiKeyId = `buflate${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    // Gateway headers arrive at once, then the body dies: the old streaming
    // route turned this into a socket error; here the headers are already
    // committed, so the failure must arrive as an event instead. The kill is
    // driven by the client seeing those headers, so no wall-clock wait.
    const { promise: failNow, resolve: failBody } = Promise.withResolvers<void>();
    const body = new ReadableStream<Uint8Array>({
      async start(controller) {
        await failNow;
        controller.error(new Error("gateway died"));
      },
    });
    mockFetch(privateCipher, () =>
      new Response(body, { status: 502, headers: { "content-type": "application/json" } }),
    );

    const baseUrl = await startServer({ pingHoldMs: 30, pingIntervalMs: 20, upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
    });
    expect(clientRes.status).toBe(200);
    expect(clientRes.headers.get("content-type")).toBe("text/event-stream");
    failBody();

    const sse = await clientRes.text();
    expect(sse).toContain("event: ping");
    expect(sse).toContain("event: error");
    // The transport cause, not a fabricated stream: the gateway call itself died.
    expect(sse).toContain("gateway call failed");
    // Never a half-delivered message.
    expect(sse).not.toContain("event: message_start");
  });

  it("rewrites Claude model names to GLM targets on the bare route", async () => {
    const apiKeyId = `model${randomHex(6)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const sseBody = 'event: message_start\ndata: {"type":"message_start"}\n\n';
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      new Response(sseBody, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const post = (body: string) =>
      fetch(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
        body,
      });

    await post(JSON.stringify({ model: "claude-sonnet-4-5", messages: [] }));
    await post(JSON.stringify({ model: "claude-opus-4-1", messages: [] }));
    const untouched = '{"model":"glm-4.7","messages":[]}';
    await post(untouched);

    expect(JSON.parse(gatewayCalls[0].body)).toEqual({
      model: "glm-5.3",
      messages: [],
    });
    expect(JSON.parse(gatewayCalls[1].body)).toEqual({ model: "glm-5.4", messages: [] });
    // A non-Claude model keeps the original bytes, not a re-serialization.
    expect(gatewayCalls[2].body).toBe(untouched);
  });

  it("rewrites a Claude model on the buffered route too", async () => {
    const apiKeyId = `bufmodel${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const reply = {
      id: "msg_model",
      type: "message",
      role: "assistant",
      model: "glm-5.3",
      content: [{ type: "text", text: "ok" }],
      stop_reason: "end_turn",
      stop_sequence: null,
      usage: { input_tokens: 1, output_tokens: 1 },
    };
    const { gatewayCalls } = mockFetch(privateCipher, () => Response.json(reply));

    const baseUrl = await startServer({ upstreamKey });
    const clientRes = await fetch(`${baseUrl}/buffered/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "claude-sonnet-4-5", stream: true, messages: [] }),
    });

    expect(clientRes.status).toBe(200);
    expect(JSON.parse(gatewayCalls[0].body)).toEqual({
      model: "glm-5.3",
      stream: false,
      messages: [],
    });
  });

  it("never forwards anthropic-beta to the gateway", async () => {
    // 2026-11-23: the gateway answered every glm-5.4 turn with a 529
    // overloaded_error (code 1305) whenever `anthropic-beta` was present.
    // Both a synthesized `mid-conversation-system-2026-04-07` and the
    // SillyTavern set (`output-128k-2025-02-19,context-1m-2025-08-07`,
    // prompt-caching) triggered it; the same request without the header
    // returned 200. The ZCode client sends no beta header here, so the
    // stealth proxy drops it rather than forwarding or inventing one.
    const apiKeyId = `beta${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const sseBody = 'event: message_start\ndata: {"type":"message_start"}\n\n';
    const { gatewayCalls } = mockFetch(privateCipher, () =>
      new Response(sseBody, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      }),
    );

    const baseUrl = await startServer({ upstreamKey });
    const post = (headers: Record<string, string>) =>
      fetch(`${baseUrl}/v1/messages`, {
        method: "POST",
        headers: {
          "x-api-key": CLIENT_KEY,
          "content-type": "application/json",
          ...headers,
        },
        body: '{"model":"glm-5.4","messages":[]}',
      });

    await post({});
    await post({
      "anthropic-beta": "output-128k-2025-02-19,context-1m-2025-08-07",
    });

    expect(gatewayCalls).toHaveLength(2);
    for (const call of gatewayCalls) {
      expect(call.headers.get("anthropic-beta")).toBeNull();
    }
  });

  it("accepts SillyTavern's `/messages` path on both routes", async () => {
    const apiKeyId = `stpath${randomHex(4)}`;
    const upstreamKey = `${apiKeyId}.sEcret`;
    const keyPair = await makeKeyPair();
    const privateCipher = await makePrivateCipher(apiKeyId, "sEcret", keyPair);
    const reply = {
      id: "msg_st",
      type: "message",
      role: "assistant",
      model: "glm-5.3-flash",
      content: [{ type: "text", text: "OK" }],
      stop_reason: "end_turn",
      stop_sequence: null,
      usage: { input_tokens: 1, output_tokens: 1 },
    };
    const { gatewayCalls } = mockFetch(privateCipher, () => Response.json(reply));

    const baseUrl = await startServer({ upstreamKey });
    // SillyTavern appends `/messages` to the configured proxy URL, so a base
    // without `/v1` arrives as `/buffered/messages`.
    const buffered = await fetch(`${baseUrl}/buffered/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "claude-sonnet-4-5", stream: true, messages: [] }),
    });
    expect(buffered.status).toBe(200);
    expect(buffered.headers.get("content-type")).toBe("text/event-stream");

    const bare = await fetch(`${baseUrl}/messages`, {
      method: "POST",
      headers: { "x-api-key": CLIENT_KEY, "content-type": "application/json" },
      body: JSON.stringify({ model: "claude-sonnet-4-5", stream: true, messages: [] }),
    });
    expect(bare.status).toBe(200);

    expect(gatewayCalls.map((call) => call.url)).toEqual([
      `${GATEWAY_BASE}/v1/messages`,
      `${GATEWAY_BASE}/v1/messages`,
    ]);
    expect(JSON.parse(gatewayCalls[0].body)).toEqual({
      model: "glm-5.3",
      stream: false,
      messages: [],
    });
  });

});

describe("zcode proxy request admission", () => {
  it("enforces the worked global and per-IP limits through complete response streaming", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 5 }, () => deferredReply());
    const { gatewayCalls } = mockFetch(
      null,
      serveReplies(replies),
      undefined,
      disabledGate,
    );
    const sourceA = "10.0.0.10";
    const baseUrl = await startServer(undefined, {
      sourceAddresses: new Map([
        [41001, sourceA],
        [41002, sourceA],
        [41003, "10.0.1.20"],
        [41004, sourceA],
        [41005, "::1"],
        [41006, sourceA],
        [41008, sourceA],
      ]),
    });
    const send = (localPort: number, forwardedFor: string, session?: string) =>
      openPost(baseUrl, credential, {
        localPort,
        headers: {
          "x-forwarded-for": forwardedFor,
          ...(session ? { "x-claude-code-session-id": session } : {}),
        },
      });

    const sessionA = crypto.randomUUID();
    const sessionB = crypto.randomUUID();
    const first = send(41001, "198.51.100.1", sessionA);
    await replies[0].started;
    replies[0].send("start");
    const firstResponse = await first.response;
    expect(firstResponse.statusCode).toBe(200);

    const second = send(41002, "198.51.100.2", sessionB);
    await replies[1].started;
    await expectBusy(send(41004, "198.51.100.1").response, replies[2].started);

    const otherIp = send(41003, "198.51.100.3");
    await replies[2].started;
    await expectBusy(send(41005, "198.51.100.4").response, replies[3].started);
    expect(gatewayCalls).toHaveLength(3);
    expect(gatewayCalls.slice(0, 2).map((call) => call.headers.get("x-session-id"))).toEqual([
      sessionA,
      sessionB,
    ]);

    replies[0].send("one");
    replies[0].close();
    expect(await readResponse(firstResponse)).toEqual({ status: 200, text: "startone" });

    const replacement = send(41006, "198.51.100.5");
    await replies[3].started;
    await expectBusy(send(41008, "198.51.100.6").response, replies[4].started);

    replies[1].send("two");
    replies[1].close();
    replies[2].send("three");
    replies[2].close();
    replies[3].send("four");
    replies[3].close();
    expect((await readResponse(await second.response)).status).toBe(200);
    expect((await readResponse(await otherIp.response)).status).toBe(200);
    expect((await readResponse(await replacement.response)).status).toBe(200);
    expect(gatewayCalls).toHaveLength(4);
  });

  it("limits both normalized messages paths and the buffered route", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 7 }, () => deferredReply());
    const { gatewayCalls } = mockFetch(
      null,
      serveReplies(replies),
      undefined,
      disabledGate,
    );
    const baseUrl = await startServer();
    const active: OpenPost[] = [];
    for (const path of ["/v1/messages", "/messages", "/buffered/messages"]) {
      const pending = openPost(baseUrl, credential, {
        path,
        body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
      });
      active.push(pending);
      await replies[active.length - 1].started;
    }

    for (const [index, path] of [
      "/v1/messages",
      "/messages",
      "/buffered/v1/messages",
      "/buffered/messages",
    ].entries()) {
      await expectBusy(openPost(baseUrl, credential, { path }).response, replies[3 + index].started);
    }
    expect(gatewayCalls).toHaveLength(3);

    for (const reply of replies) {
      reply.send(bufferedMessage());
      reply.close();
    }
    for (const pending of active) {
      expect((await readResponse(await pending.response)).status).toBe(200);
    }
  });

  it("does not limit OPTIONS, invalid credentials, other methods, or other paths", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 3 }, () => deferredReply());
    const { gatewayCalls } = mockFetch(
      null,
      (calls) => {
        if (calls.length <= 3) {
          replies[calls.length - 1].begin();
          return replies[calls.length - 1].response;
        }
        return Response.json({ ok: true });
      },
      undefined,
      disabledGate,
    );
    const baseUrl = await startServer();
    const active: OpenPost[] = [];
    for (let i = 0; i < 3; i += 1) {
      const pending = openPost(baseUrl, credential);
      active.push(pending);
      await replies[i].started;
    }

    const options = await fetch(`${baseUrl}/v1/messages`, { method: "OPTIONS" });
    expect(options.status).toBe(204);
    const invalid = await openPost(baseUrl, "invalid").response;
    expect(invalid.statusCode).toBe(401);
    await readResponse(invalid);

    for (const [method, path] of [
      ["GET", "/v1/messages"],
      ["POST", "/v1/messages/count_tokens"],
      ["PUT", "/v1/messages"],
      ["POST", "/buffered/health"],
    ] as const) {
      const response = await fetch(`${baseUrl}${path}`, {
        method,
        headers: { "x-api-key": credential },
        ...(method === "GET" ? {} : { body: "{}" }),
      });
      expect(response.status).toBe(200);
      await response.json();
    }
    expect(gatewayCalls).toHaveLength(7);

    for (const reply of replies) {
      reply.send("done");
      reply.close();
    }
    await Promise.all(active.map(async (pending) => readResponse(await pending.response)));
  });

  it("acquires a slot before reading the request body", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 4 }, () => deferredReply());
    const { gatewayCalls } = mockFetch(
      null,
      serveReplies(replies),
      undefined,
      disabledGate,
    );
    const headersReceived = Promise.withResolvers<void>();
    const baseUrl = await startServer(undefined, {
      onRequest: () => headersReceived.resolve(),
    });

    const slow = openPost(baseUrl, credential, { body: null });
    slow.request.write('{"model":');
    await headersReceived.promise;
    const second = openPost(baseUrl, credential);
    await replies[0].started;
    const third = openPost(baseUrl, credential);
    await replies[1].started;
    await expectBusy(openPost(baseUrl, credential).response, replies[2].started);

    slow.request.end('"glm-4.7"}');
    await replies[2].started;
    replies[2].send("slow done");
    replies[2].close();
    expect((await readResponse(await slow.response)).status).toBe(200);

    const replacement = openPost(baseUrl, credential);
    await replies[3].started;
    replies[3].send("next done");
    replies[3].close();
    expect((await readResponse(await replacement.response)).status).toBe(200);
    replies[0].send("second done");
    replies[0].close();
    replies[1].send("third done");
    replies[1].close();
    await readResponse(await second.response);
    await readResponse(await third.response);
    expect(gatewayCalls).toHaveLength(4);
  });

  it("holds a buffered slot until the whole upstream reply is buffered", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 4 }, () => deferredReply());
    mockFetch(
      null,
      serveReplies(replies),
      undefined,
      disabledGate,
    );
    const baseUrl = await startServer({ pingHoldMs: 0, pingIntervalMs: 1_000 });
    const buffered = openPost(baseUrl, credential, {
      path: "/buffered/v1/messages",
      body: JSON.stringify({ model: "glm-4.7", stream: true, messages: [] }),
    });
    await replies[0].started;
    const bufferedResponse = await buffered.response;
    expect(bufferedResponse.statusCode).toBe(200);

    const second = openPost(baseUrl, credential);
    await replies[1].started;
    const third = openPost(baseUrl, credential);
    await replies[2].started;
    await expectBusy(openPost(baseUrl, credential).response, replies[3].started);

    replies[0].send(bufferedMessage("buffered done"));
    replies[0].close();
    expect((await readResponse(bufferedResponse)).text).toContain("event: message_stop");

    const replacement = openPost(baseUrl, credential);
    await replies[3].started;
    replies[3].send("next done");
    replies[3].close();
    expect((await readResponse(await replacement.response)).status).toBe(200);
    replies[1].send("second done");
    replies[1].close();
    replies[2].send("third done");
    replies[2].close();
    await readResponse(await second.response);
    await readResponse(await third.response);
  });

  it("releases a slot after an upstream stream error", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 4 }, () => deferredReply());
    mockFetch(
      null,
      serveReplies(replies),
      undefined,
      disabledGate,
    );
    const baseUrl = await startServer();
    const first = openPost(baseUrl, credential);
    await replies[0].started;
    replies[0].send("partial");
    const firstResponse = await first.response;
    const firstBody = readResponse(firstResponse);
    const second = openPost(baseUrl, credential);
    await replies[1].started;
    const third = openPost(baseUrl, credential);
    await replies[2].started;
    await expectBusy(openPost(baseUrl, credential).response, replies[3].started);

    replies[0].fail(new Error("gateway stream broke"));
    await expect(firstBody).rejects.toThrow();
    const replacement = openPost(baseUrl, credential);
    await replies[3].started;
    replies[3].send("recovered");
    replies[3].close();
    expect(await readResponse(await replacement.response)).toEqual({
      status: 200,
      text: "recovered",
    });
    replies[1].send("second done");
    replies[1].close();
    replies[2].send("third done");
    replies[2].close();
    await readResponse(await second.response);
    await readResponse(await third.response);
  });

  it("releases a slot after a client disconnects", async () => {
    const credential = CLIENT_KEY;
    const replies = Array.from({ length: 4 }, () => deferredReply());
    mockFetch(
      null,
      serveReplies(replies),
      undefined,
      disabledGate,
    );
    const disconnected = Promise.withResolvers<void>();
    let watchFirstResponse = true;
    const baseUrl = await startServer(undefined, {
      onRequest: (_request, response) => {
        if (!watchFirstResponse) return;
        watchFirstResponse = false;
        response.once("close", () => disconnected.resolve());
      },
    });
    const first = openPost(baseUrl, credential);
    await replies[0].started;
    replies[0].send("partial");
    const firstResponse = await first.response;
    firstResponse.on("error", () => {});
    const second = openPost(baseUrl, credential);
    void readResponse(firstResponse).catch(() => {});
    await replies[1].started;
    const third = openPost(baseUrl, credential);
    await replies[2].started;
    await expectBusy(openPost(baseUrl, credential).response, replies[3].started);

    first.request.destroy();
    await disconnected.promise;
    const replacement = openPost(baseUrl, credential);
    await replies[3].started;
    replies[3].send("recovered");
    replies[3].close();
    expect(await readResponse(await replacement.response)).toEqual({
      status: 200,
      text: "recovered",
    });
    replies[1].send("second done");
    replies[1].close();
    replies[2].send("third done");
    replies[2].close();
    await readResponse(await second.response);
    await readResponse(await third.response);
  });

  it("keeps a signing retry inside one acquired slot", async () => {
    const credential = CLIENT_KEY;
    const retryReply = deferredReply();
    const otherReplies = Array.from({ length: 3 }, () => deferredReply());
    mockFetch(
      null,
      (calls) => {
        if (calls.length === 1) {
          return Response.json({ error: { message: "INVALID_API_KEY" } }, { status: 401 });
        }
        if (calls.length === 2) {
          retryReply.begin();
          return retryReply.response;
        }
        const reply = otherReplies[calls.length - 3];
        reply.begin();
        return reply.response;
      },
      undefined,
      disabledGate,
    );
    const baseUrl = await startServer();
    const retrying = openPost(baseUrl, credential);
    await retryReply.started;
    const second = openPost(baseUrl, credential);
    await otherReplies[0].started;
    const third = openPost(baseUrl, credential);
    await otherReplies[1].started;
    await expectBusy(openPost(baseUrl, credential).response, otherReplies[2].started);

    retryReply.send("retry done");
    retryReply.close();
    expect((await readResponse(await retrying.response)).status).toBe(200);
    const replacement = openPost(baseUrl, credential);
    await otherReplies[2].started;
    otherReplies[2].send("next done");
    otherReplies[2].close();
    expect((await readResponse(await replacement.response)).status).toBe(200);
    otherReplies[0].send("second done");
    otherReplies[0].close();
    otherReplies[1].send("third done");
    otherReplies[1].close();
    await readResponse(await second.response);
    await readResponse(await third.response);
  });

  it.each([
    { sourceAddress: "::1", basePort: 42001 },
    { sourceAddress: "::ffff:127.0.0.1", basePort: 42101 },
    { sourceAddress: "127.0.0.2", basePort: 42201 },
  ])(
    "exempts loopback source $sourceAddress from the per-IP limit only",
    async ({ sourceAddress, basePort }) => {
      const credential = CLIENT_KEY;
      const replies = Array.from({ length: 4 }, () => deferredReply());
      const { gatewayCalls } = mockFetch(
        null,
        serveReplies(replies),
        undefined,
        disabledGate,
      );
      const ports = [basePort, basePort + 1, basePort + 2, basePort + 3];
      const baseUrl = await startServer(undefined, {
        sourceAddresses: new Map(ports.map((port): [number, string] => [port, sourceAddress])),
      });
      const active: OpenPost[] = [];
      for (const localPort of ports.slice(0, 3)) {
        const pending = openPost(baseUrl, credential, { localPort });
        active.push(pending);
        await replies[active.length - 1].started;
      }
      await expectBusy(openPost(baseUrl, credential, { localPort: ports[3] }).response, replies[3].started);
      expect(gatewayCalls).toHaveLength(3);

      for (const reply of replies) {
        reply.send("done");
        reply.close();
      }
      await Promise.all(active.map(async (pending) => readResponse(await pending.response)));
    },
  );
});
