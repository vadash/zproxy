/**
 * Capture tooling for the real ZCode client, used to keep this proxy's
 * stealth header set honest across model releases.
 *
 * Two modes:
 *
 * - `reverse`: an HTTP reverse proxy. The app is launched with
 *   `ZCODE_BASE_URL=http://127.0.0.1:<port>`, which the bundle accepts
 *   (`zR` allows http and https), so every zcode-origin call arrives in
 *   plaintext and is forwarded to the real origin with the same method,
 *   path, headers, and body. No certificates involved.
 * - `mitm`: an HTTPS CONNECT proxy with a locally generated CA. The app is
 *   launched with `HTTPS_PROXY`, `NODE_USE_ENV_PROXY=1`,
 *   `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, and
 *   `NODE_TLS_REJECT_UNAUTHORIZED=0`; Chromium also gets `--proxy-server`
 *   and `--ignore-certificate-errors`. This catches traffic the app sends to
 *   origins other than the configurable zcode origin (api.z.ai model calls,
 *   for example). No certificate pinning exists in the bundle beyond normal
 *   TLS verification; these env vars are the bypass.
 *
 * Captures are JSONL. Credential-bearing header values are redacted; request
 * bodies are hashed unless `withBody` is set (chat content is sensitive).
 * `diffCaptureHeaders` compares a captured model request against what this
 * proxy sends today, which is the point of the tool.
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import tls from "node:tls";
import { ZCODE_SET_HEADERS } from "./zcode-headers";

/** Per-request capture record appended as one JSONL line. */
export interface CaptureRecord {
  ts: string;
  mode: "reverse" | "mitm";
  host: string;
  method: string;
  path: string;
  status?: number;
  durationMs?: number;
  reqHeaders: Record<string, string>;
  reqBodyBytes: number;
  reqBodySha256: string;
  /** Top-level JSON keys, when the body parsed as an object within the cap. */
  bodyKeys?: string[];
  /** `model` field of a parsed JSON body, when present. */
  model?: string;
  /** Full body text (only with `withBody`). */
  reqBody?: string;
  reqBodyTruncated?: boolean;
  respBytes?: number;
  error?: string;
}

/** Header names whose values must never reach a capture file. */
const REDACTED_HEADERS: Record<string, true> = {
  authorization: true,
  "x-api-key": true,
  "x-zcode-authorization": true,
  cookie: true,
  "set-cookie": true,
};

/** Headers a proxy or client may rewrite; excluded from the stealth diff. */
const IGNORED_DIFF_HEADERS: Record<string, true> = {
  host: true,
  connection: true,
  "proxy-connection": true,
  "content-length": true,
  "transfer-encoding": true,
  "accept-encoding": true,
  "keep-alive": true,
  te: true,
  upgrade: true,
  "sec-fetch-mode": true,
  "sec-fetch-site": true,
  "sec-fetch-dest": true,
  "sec-ch-ua": true,
  "sec-ch-ua-mobile": true,
  "sec-ch-ua-platform": true,
};

/** Values the proxy controls; compared against the real client. */
export const PROXY_HEADER_VALUES: Readonly<Record<string, string>> = {
  ...ZCODE_SET_HEADERS,
  "anthropic-version": "2023-06-01",
  "x-zcode-session-type": "main",
};

/** Names the proxy sends that carry per-request or per-credential values. */
export const PROXY_HEADER_NAMES: readonly string[] = [
  ...Object.keys(PROXY_HEADER_VALUES),
  "x-api-key",
  "authorization",
  "x-session-id",
  "x-request-id",
  "x-query-id",
  "x-zcode-trace-id",
  "x-client-ts",
  "x-client-nonce",
  "x-client-pow",
  "x-client-sig",
  "content-type",
  "accept",
];

/** Redacts credential-bearing values while keeping the header names. */
export function redactHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const name = rawName.toLowerCase();
    const value = Array.isArray(rawValue) ? rawValue.join(", ") : (rawValue ?? "");
    out[name] = REDACTED_HEADERS[name] ? `<redacted len=${value.length}>` : value;
  }
  return out;
}

/** Missing, extra, and mismatched static values between client and proxy. */
export interface CaptureDiff {
  missingFromProxy: string[];
  extraInProxy: string[];
  valueDiffs: { name: string; captured: string; proxy: string }[];
}

/** Compares a captured model request's headers with the proxy's header set. */
export function diffCaptureHeaders(captured: Record<string, string>): CaptureDiff {
  const client = new Map(
    Object.entries(captured)
      .map(([name, value]) => [name.toLowerCase(), value] as const)
      .filter(([name]) => !IGNORED_DIFF_HEADERS[name]),
  );
  const proxy = new Set(PROXY_HEADER_NAMES);
  const missingFromProxy = [...client.keys()].filter((name) => !proxy.has(name)).sort();
  const extraInProxy = [...proxy].filter((name) => !client.has(name)).sort();
  const valueDiffs: CaptureDiff["valueDiffs"] = [];
  for (const [name, expected] of Object.entries(PROXY_HEADER_VALUES)) {
    const actual = client.get(name);
    if (actual !== undefined && actual !== expected) {
      valueDiffs.push({ name, captured: actual, proxy: expected });
    }
  }
  return { missingFromProxy, extraInProxy, valueDiffs };
}

/** Largest request body kept for logging; forwarding is never capped. */
const LOG_BODY_CAP_BYTES = 2 * 1024 * 1024;

/** Hop-by-hop headers stripped before forwarding upstream. */
const HOP_BY_HOP: Record<string, true> = {
  "proxy-connection": true,
  "proxy-authorization": true,
  "proxy-authenticate": true,
  connection: true,
  "keep-alive": true,
  te: true,
  trailer: true,
  upgrade: true,
};

/** Copies request headers for upstream, dropping hop-by-hop fields. */
function forwardableHeaders(
  headers: http.IncomingHttpHeaders,
  host: string,
): http.OutgoingHttpHeaders {
  const out: http.OutgoingHttpHeaders = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || HOP_BY_HOP[name]) continue;
    out[name] = value;
  }
  out.host = host;
  return out;
}

/** Appends capture records synchronously; capture volume is tiny. */
export class CaptureLog {
  readonly path: string;
  #listeners = new Set<(record: CaptureRecord) => void>();

  constructor(path: string) {
    mkdirSync(dirname(path), { recursive: true });
    this.path = path;
  }

  /** Registers a live tail; returns the unsubscribe function. */
  onRecord(listener: (record: CaptureRecord) => void): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  write(record: CaptureRecord): void {
    appendFileSync(this.path, `${JSON.stringify(record)}\n`);
    for (const listener of this.#listeners) listener(record);
  }

  close(): void {}
}

/** Config shared by both capture modes. */
export interface CaptureOptions {
  log: CaptureLog;
  withBody: boolean;
}

/** Buffers a request body for logging while forwarding every chunk. */
function tapRequestBody(
  req: http.IncomingMessage,
  options: CaptureOptions,
): { chunks: Buffer[]; bytes: number } {
  const state = { chunks: [] as Buffer[], bytes: 0 };
  req.on("data", (chunk: Buffer) => {
    state.bytes += chunk.length;
    // Buffer a bounded copy regardless of `withBody`: the model name and
    // body keys are useful even when the chat text itself is not stored.
    if (state.bytes <= LOG_BODY_CAP_BYTES) state.chunks.push(chunk);
  });
  return state;
}

/** Builds the JSONL record for one proxied call. */
function recordFrom(
  mode: CaptureRecord["mode"],
  host: string,
  req: http.IncomingMessage,
  options: CaptureOptions,
  tap: { chunks: Buffer[]; bytes: number },
  startedAt: number,
  status: number | undefined,
  respBytes: number | undefined,
  error: string | undefined,
): CaptureRecord {
  const body = Buffer.concat(tap.chunks);
  const record: CaptureRecord = {
    ts: new Date().toISOString(),
    mode,
    host,
    method: req.method ?? "GET",
    path: req.url ?? "/",
    status,
    durationMs: Date.now() - startedAt,
    reqHeaders: redactHeaders(req.headers),
    reqBodyBytes: tap.bytes,
    reqBodySha256: createHash("sha256").update(body).digest("hex"),
    respBytes,
    error,
  };
  if (tap.chunks.length > 0) {
    const text = body.toString("utf8");
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        const recordObj = parsed as Record<string, unknown>;
        record.bodyKeys = Object.keys(recordObj);
        if (typeof recordObj.model === "string") record.model = recordObj.model;
      }
    } catch {
      // Not JSON; bodyKeys stays absent.
    }
    if (options.withBody) record.reqBody = text;
    if (tap.bytes > body.length) record.reqBodyTruncated = true;
  }
  return record;
}

/**
 * Reverse-mode proxy: serves plaintext HTTP and forwards each call to
 * `upstreamOrigin` (https://zcode.z.ai by default) with the same method,
 * path, headers, and body. Response bytes stream back untouched.
 */
export function createReverseCaptureServer(
  upstreamOrigin: string,
  options: CaptureOptions,
): http.Server {
  const upstream = new URL(upstreamOrigin);
  const transport = upstream.protocol === "http:" ? http : https;
  return http.createServer((req, res) => {
    const startedAt = Date.now();
    const tap = tapRequestBody(req, options);
    const headers = forwardableHeaders(req.headers, upstream.host);
    const proxied = transport.request(
      {
        protocol: upstream.protocol,
        hostname: upstream.hostname,
        port: upstream.port || (upstream.protocol === "https:" ? 443 : 80),
        method: req.method,
        path: req.url ?? "/",
        headers,
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode ?? 0;
        const responseHeaders: http.OutgoingHttpHeaders = { ...upstreamRes.headers };
        delete responseHeaders.connection;
        res.writeHead(status, responseHeaders);
        upstreamRes.pipe(res);
        let respBytes = 0;
        upstreamRes.on("data", (chunk: Buffer) => {
          respBytes += chunk.length;
        });
        const finish = (error?: string) =>
          options.log.write(
            recordFrom("reverse", upstream.host, req, options, tap, startedAt, status, respBytes, error),
          );
        upstreamRes.on("end", () => finish());
        upstreamRes.on("error", (err) => finish(err.message));
      },
    );
    proxied.on("error", (err) => {
      options.log.write(
        recordFrom("reverse", upstream.host, req, options, tap, startedAt, undefined, undefined, err.message),
      );
      if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "capture upstream failed", detail: err.message }));
    });
    req.on("error", () => proxied.destroy());
    req.pipe(proxied);
  });
}

/** Directory holding the capture CA and per-host leaf certificates. */
export function defaultCaDir(): string {
  return join(process.cwd(), ".zcode-capture", "ca");
}

/** Default JSONL path. */
export function defaultCaptureLog(): string {
  return join(process.cwd(), ".zcode-capture", "captures.jsonl");
}

/** Refuses to run without OpenSSL, which issues the capture certificates. */
function openssl(args: string[]): void {
  try {
    execFileSync("openssl", args, { stdio: "ignore", timeout: 30_000 });
  } catch (err) {
    throw new Error(
      `openssl failed (${args[0]}): ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/** Creates the capture CA once and returns its certificate and key paths. */
export function ensureCaptureCa(caDir = defaultCaDir()): { caFile: string; keyFile: string } {
  mkdirSync(caDir, { recursive: true });
  const caFile = join(caDir, "ca.pem");
  const keyFile = join(caDir, "ca-key.pem");
  if (existsSync(caFile) && existsSync(keyFile)) return { caFile, keyFile };
  openssl([
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyFile, "-out", caFile, "-days", "30",
    "-subj", "/CN=ZCode Capture CA",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  ]);
  return { caFile, keyFile };
}

/**
 * Issues (or reuses) a leaf certificate for one host, signed by the capture
 * CA. IP literals get an IP SAN; DNS names a DNS SAN.
 */
export function issueCaptureLeaf(
  host: string,
  caDir = defaultCaDir(),
): { key: string; cert: string } {
  const { caFile, keyFile } = ensureCaptureCa(caDir);
  const base = join(caDir, `leaf-${host.replace(/[^a-zA-Z0-9.-]/g, "_")}`);
  const key = `${base}.key`;
  const cert = `${base}.pem`;
  if (existsSync(key) && existsSync(cert)) {
    return { key: readFileSync(key, "utf8"), cert: readFileSync(cert, "utf8") };
  }
  const csr = `${base}.csr`;
  const san = net.isIP(host) ? `IP:${host}` : `DNS:${host}`;
  openssl([
    "req", "-new", "-newkey", "rsa:2048", "-nodes",
    "-keyout", key, "-out", csr, "-subj", `/CN=${host}`,
    "-addext", `subjectAltName=${san}`,
  ]);
  openssl([
    "x509", "-req", "-in", csr,
    "-CA", caFile, "-CAkey", keyFile, "-CAcreateserial",
    "-days", "7", "-copy_extensions", "copy", "-out", cert,
  ]);
  return { key: readFileSync(key, "utf8"), cert: readFileSync(cert, "utf8") };
}

/** Splits a CONNECT target (`host:port`, `[v6]:port`) into host and port. */
export function parseConnectTarget(target: string): { host: string; port: number } {
  const lastColon = target.lastIndexOf(":");
  if (lastColon < 0) return { host: target, port: 443 };
  const host = target.slice(0, lastColon).replace(/^\[|\]$/g, "");
  const port = Number(target.slice(lastColon + 1)) || 443;
  return { host, port };
}

/**
 * MITM mode: a CONNECT proxy that terminates TLS with a per-host leaf cert
 * and forwards decrypted HTTP/1.1 calls upstream. SSE and streamed bodies
 * pass through unchanged.
 */
export async function createMitmCaptureServer(
  options: CaptureOptions,
  caDir = defaultCaDir(),
): Promise<http.Server> {
  const contextCache = new Map<string, tls.SecureContext>();
  const contextFor = (host: string): tls.SecureContext => {
    let context = contextCache.get(host);
    if (context === undefined) {
      const leaf = issueCaptureLeaf(host, caDir);
      context = tls.createSecureContext({ key: leaf.key, cert: leaf.cert });
      contextCache.set(host, context);
    }
    return context;
  };
  // Fallback certificate for clients that send no SNI.
  const fallbackLeaf = issueCaptureLeaf("localhost", caDir);

  const inner = https.createServer(
    {
      key: fallbackLeaf.key,
      cert: fallbackLeaf.cert,
      ALPNProtocols: ["http/1.1"],
      SNICallback: (servername, callback) => {
        try {
          callback(null, contextFor(servername));
        } catch (err) {
          callback(err as Error);
        }
      },
    },
    (req, res) => {
      const startedAt = Date.now();
      const host = (req.headers.host ?? "unknown").replace(/:\d+$/, "");
      const tap = tapRequestBody(req, options);
      const headers = forwardableHeaders(req.headers, host);
      const proxied = https.request(
        { hostname: host, method: req.method, path: req.url ?? "/", headers },
        (upstreamRes) => {
          const status = upstreamRes.statusCode ?? 0;
          const responseHeaders: http.OutgoingHttpHeaders = { ...upstreamRes.headers };
          delete responseHeaders.connection;
          res.writeHead(status, responseHeaders);
          upstreamRes.pipe(res);
          let respBytes = 0;
          upstreamRes.on("data", (chunk: Buffer) => {
            respBytes += chunk.length;
          });
          const finish = (error?: string) =>
            options.log.write(
              recordFrom("mitm", host, req, options, tap, startedAt, status, respBytes, error),
            );
          upstreamRes.on("end", () => finish());
          upstreamRes.on("error", (err) => finish(err.message));
        },
      );
      proxied.on("error", (err) => {
        options.log.write(
          recordFrom("mitm", host, req, options, tap, startedAt, undefined, undefined, err.message),
        );
        if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "capture upstream failed", detail: err.message }));
      });
      req.on("error", () => proxied.destroy());
      req.pipe(proxied);
    },
  );
  const listening = Promise.withResolvers<void>();
  inner.once("error", listening.reject);
  inner.listen(0, "127.0.0.1", listening.resolve);
  await listening.promise;
  const innerAddress = inner.address();
  if (innerAddress === null || typeof innerAddress === "string") {
    throw new Error("capture MITM server did not expose a port");
  }
  const innerPort = innerAddress.port;

  const proxy = http.createServer((_req, res) => {
    res.writeHead(400, { "content-type": "text/plain" });
    res.end("CONNECT only\n");
  });
  proxy.on("connect", (req, clientSocket, head) => {
    const { host } = parseConnectTarget(req.url ?? "");
    try {
      contextFor(host);
    } catch (err) {
      clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      options.log.write({
        ts: new Date().toISOString(),
        mode: "mitm",
        host,
        method: "CONNECT",
        path: req.url ?? "",
        reqHeaders: redactHeaders(req.headers),
        reqBodyBytes: 0,
        reqBodySha256: "",
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const upstream = net.connect(innerPort, "127.0.0.1", () => {
      if (head.length > 0) upstream.write(head);
      clientSocket.pipe(upstream);
      upstream.pipe(clientSocket);
    });
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });
  proxy.on("close", () => inner.close());
  return proxy;
}

/**
 * Clears the builtin-catalog refresh backoff the app persists under
 * `~/.zcode/v2/runtime/provider`. After repeated CDN failures the app falls
 * back to a stale local catalog; for long enough, that catalog predates the
 * newest model ids (on 2026-11-23 it hid GLM-5.4: revision 44 was served
 * locally while revision 47 was the live one). Resetting makes the next
 * launch fetch the current catalog. Returns the rewritten file paths.
 */
export function resetProviderRefreshBackoff(
  root = join(homedir(), ".zcode", "v2", "runtime", "provider"),
): string[] {
  const changed: string[] = [];
  const visit = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(path);
        continue;
      }
      if (entry.name !== "zcode-builtin-refresh.json") continue;
      try {
        const state = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
        state.leaseUntil = 0;
        state.nextEligibleAt = 0;
        state.failureCount = 0;
        writeFileSync(path, `${JSON.stringify(state, null, 2)}\n`);
        changed.push(path);
      } catch {
        // A corrupt state file is left for the app to replace.
      }
    }
  };
  visit(root);
  return changed;
}

/**
 * Seeds every endpoint directory of an installed app version with that
 * version's newest builtin catalog. Provider state is keyed by endpoint
 * origin, so pointing `ZCODE_BASE_URL` at localhost makes the app create a
 * fresh `endpoint-…` directory from the packaged fallback (revision 44 on
 * 2026-11-23) while the real endpoint holds revision 47. The override
 * endpoint's remote refresh also fails, so it would stay stale and hide
 * newer models. Copying the newest sibling catalog (same app version) makes
 * the capture instance show the same models as a normal launch.
 *
 * Returns the destination paths that were written.
 */
export function seedProviderCatalogs(
  root = join(homedir(), ".zcode", "v2", "runtime", "provider"),
): string[] {
  const catalogs: { path: string; revision: number; versionDir: string }[] = [];
  const visit = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(path);
        continue;
      }
      if (entry.name !== "zcode-builtin.json" || !dir.split(/[\\/]/).at(-1)?.startsWith("endpoint-")) {
        continue;
      }
      try {
        const parsed = JSON.parse(readFileSync(path, "utf8")) as { revision?: unknown };
        catalogs.push({
          path,
          revision: typeof parsed.revision === "number" ? parsed.revision : -1,
          versionDir: dirname(dir),
        });
      } catch {
        // Unreadable catalog: leave it for the app.
      }
    }
  };
  visit(root);

  const byVersion = new Map<string, typeof catalogs>();
  for (const entry of catalogs) {
    const group = byVersion.get(entry.versionDir) ?? [];
    group.push(entry);
    byVersion.set(entry.versionDir, group);
  }

  const written: string[] = [];
  for (const group of byVersion.values()) {
    if (group.length < 2) continue;
    const newest = group.reduce((best, entry) =>
      entry.revision > best.revision ? entry : best,
    );
    for (const entry of group) {
      if (entry.revision >= newest.revision) continue;
      copyFileSync(newest.path, entry.path);
      written.push(entry.path);
    }
  }
  return written;
}

/** ZCode desktop executable path, overridable for non-default installs. */
export function resolveZcodeExe(): string {
  return (
    process.env.ZCODE_EXE_PATH ??
    `${process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local")}\\Programs\\ZCode\\ZCode.exe`
  );
}

/** Environment that makes the app and its CLI child trust the capture CA. */
export function captureLaunchEnv(
  caFile: string,
  proxyUrl: string,
  reverseOrigin?: string,
): NodeJS.ProcessEnv {
  // Reverse mode needs no TLS bypass: the app talks plaintext to the local
  // reverse proxy, which forwards to the real origin itself.
  if (reverseOrigin !== undefined) {
    return {
      ...process.env,
      ZCODE_BASE_URL: reverseOrigin,
      ZCODE_ENDPOINT_ORIGIN: reverseOrigin,
    };
  }
  return {
    ...process.env,
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    ALL_PROXY: proxyUrl,
    NO_PROXY: "localhost,127.0.0.1,::1",
    NODE_USE_ENV_PROXY: "1",
    NODE_EXTRA_CA_CERTS: caFile,
    SSL_CERT_FILE: caFile,
    NODE_TLS_REJECT_UNAUTHORIZED: "0",
  };
}
