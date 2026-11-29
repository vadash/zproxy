import { describe, it, expect, afterEach } from "vitest";
import { createServer, type Server } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CaptureLog,
  resetProviderRefreshBackoff,
  seedProviderCatalogs,
  createReverseCaptureServer,
  diffCaptureHeaders,
  parseConnectTarget,
  redactHeaders,
  type CaptureRecord,
} from "../../src/zcode-capture";

const servers: Server[] = [];
const tempDirs: string[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function listen(server: Server): Promise<string> {
  const { promise, resolve } = Promise.withResolvers<string>();
  server.listen(0, "127.0.0.1", () => {
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("no port");
    resolve(`http://127.0.0.1:${address.port}`);
  });
  return promise;
}

function tempLog(): { log: CaptureLog; path: string } {
  const dir = mkdtempSync(join(tmpdir(), "zcode-capture-"));
  tempDirs.push(dir);
  const path = join(dir, "captures.jsonl");
  return { log: new CaptureLog(path), path };
}

/** Resolves when the log receives its next record; no wall-clock polling. */
function nextRecord(log: CaptureLog): Promise<CaptureRecord> {
  const { promise, resolve } = Promise.withResolvers<CaptureRecord>();
  log.onRecord(resolve);
  return promise;
}

describe("redactHeaders", () => {
  it("keeps header names, redacts credentials, and lowercases names", () => {
    const headers = redactHeaders({
      Authorization: "Bearer secret",
      "X-Api-Key": "id.secret",
      cookie: "session=abc",
      "x-client-sig": "signature",
      "content-type": "application/json",
    });
    expect(headers.authorization).toBe("<redacted len=13>");
    expect(headers["x-api-key"]).toBe("<redacted len=9>");
    expect(headers.cookie).toBe("<redacted len=11>");
    expect(headers["x-client-sig"]).toBe("signature");
    expect(headers["content-type"]).toBe("application/json");
  });
});

describe("diffCaptureHeaders", () => {
  it("reports headers the real client sends that the proxy does not", () => {
    const diff = diffCaptureHeaders({
      "content-type": "application/json",
      "x-zcode-authorization": "Bearer token",
      "user-agent": "ZCode/4.0.0 ai-sdk/provider-utils/4.0.27",
      "anthropic-version": "2023-06-01",
    });
    expect(diff.missingFromProxy).toContain("x-zcode-authorization");
    // Host and length headers are transport noise, not stealth signal.
    expect(diff.missingFromProxy).not.toContain("content-length");
  });

  it("reports proxy headers absent from the client and value drift", () => {
    const diff = diffCaptureHeaders({
      "anthropic-version": "2023-06-01",
      "user-agent": "ZCode/3.99.0 ai-sdk/provider-utils/4.0.27",
    });
    expect(diff.extraInProxy).toContain("x-client-sig");
    expect(diff.valueDiffs).toContainEqual({
      name: "user-agent",
      captured: "ZCode/3.99.0 ai-sdk/provider-utils/4.0.27",
      proxy: expect.stringMatching(/^ZCode\//),
    });
  });
});

describe("parseConnectTarget", () => {
  it("splits host:port, defaults to 443, and strips IPv6 brackets", () => {
    expect(parseConnectTarget("api.z.ai:443")).toEqual({ host: "api.z.ai", port: 443 });
    expect(parseConnectTarget("zcode.z.ai")).toEqual({ host: "zcode.z.ai", port: 443 });
    expect(parseConnectTarget("[::1]:8443")).toEqual({ host: "::1", port: 8443 });
  });
});

describe("resetProviderRefreshBackoff", () => {
  it("clears the backoff while keeping the release pointer", () => {
    const dir = mkdtempSync(join(tmpdir(), "zcode-provider-"));
    tempDirs.push(dir);
    const nested = join(dir, "4.0.0", "endpoint-x");
    mkdirSync(nested, { recursive: true });
    const file = join(nested, "zcode-builtin-refresh.json");
    writeFileSync(
      file,
      JSON.stringify({
        leaseId: "lease",
        leaseUntil: 123,
        nextEligibleAt: 456,
        failureCount: 8,
        releaseUrl: "https://cdn-zcode.z.ai/release.json",
      }),
    );

    expect(resetProviderRefreshBackoff(dir)).toEqual([file]);
    expect(JSON.parse(readFileSync(file, "utf8"))).toMatchObject({
      leaseId: "lease",
      leaseUntil: 0,
      nextEligibleAt: 0,
      failureCount: 0,
      releaseUrl: "https://cdn-zcode.z.ai/release.json",
    });
    expect(resetProviderRefreshBackoff(join(dir, "missing"))).toEqual([]);
  });
});

describe("seedProviderCatalogs", () => {
  it("copies each app version's newest catalog into its stale endpoint dirs", () => {
    const dir = mkdtempSync(join(tmpdir(), "zcode-catalog-"));
    tempDirs.push(dir);
    const endpoint = (version: string, name: string, revision: number) => {
      const path = join(dir, version, name);
      mkdirSync(path, { recursive: true });
      writeFileSync(join(path, "zcode-builtin.json"), JSON.stringify({ revision }));
      return path;
    };
    const stale40 = endpoint("4.0.0", "endpoint-local", 44);
    const fresh40 = endpoint("4.0.0", "endpoint-real", 47);
    const stale319 = endpoint("3.19.1", "endpoint-old", 28);
    const fresh319 = endpoint("3.19.1", "endpoint-new", 30);

    expect(seedProviderCatalogs(dir).sort()).toEqual(
      [join(stale40, "zcode-builtin.json"), join(stale319, "zcode-builtin.json")].sort(),
    );
    const revision = (path: string) =>
      (JSON.parse(readFileSync(join(path, "zcode-builtin.json"), "utf8")) as { revision: number })
        .revision;
    expect(revision(stale40)).toBe(47);
    expect(revision(stale319)).toBe(30);
    expect(revision(fresh40)).toBe(47);
    expect(revision(fresh319)).toBe(30);
    expect(seedProviderCatalogs(join(dir, "missing"))).toEqual([]);
  });
});

describe("createReverseCaptureServer", () => {
  it("forwards the call upstream and logs a redacted, model-aware record", async () => {
    const upstreamCalls: { path: string; headers: Record<string, string>; body: string }[] = [];
    const upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        upstreamCalls.push({
          path: req.url ?? "",
          headers: Object.fromEntries(
            Object.entries(req.headers).map(([name, value]) => [
              name,
              Array.isArray(value) ? value.join(", ") : (value ?? ""),
            ]),
          ),
          body: Buffer.concat(chunks).toString("utf8"),
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });
    servers.push(upstream);
    const upstreamUrl = await listen(upstream);

    const { log, path } = tempLog();
    const capture = createReverseCaptureServer(upstreamUrl, { log, withBody: false });
    servers.push(capture);
    const captureUrl = await listen(capture);
    const recorded = nextRecord(log);

    const clientRes = await fetch(`${captureUrl}/api/v1/zcode-plan/anthropic/v1/messages`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer id.secret",
        "x-api-key": "id.secret",
        "x-claude-code-session-id": "11111111-2222-4333-8444-555555555555",
      },
      body: '{"model":"GLM-5.4","stream":true,"messages":[]}',
    });
    expect(clientRes.status).toBe(200);
    expect(await clientRes.text()).toBe('{"ok":true}');

    expect(upstreamCalls).toHaveLength(1);
    expect(upstreamCalls[0].path).toBe("/api/v1/zcode-plan/anthropic/v1/messages");
    expect(upstreamCalls[0].body).toBe('{"model":"GLM-5.4","stream":true,"messages":[]}');
    expect(upstreamCalls[0].headers["x-claude-code-session-id"]).toBe(
      "11111111-2222-4333-8444-555555555555",
    );
    expect(upstreamCalls[0].headers.host).toBe(new URL(upstreamUrl).host);

    const record = await recorded;
    expect(record.mode).toBe("reverse");
    expect(record.method).toBe("POST");
    expect(record.path).toBe("/api/v1/zcode-plan/anthropic/v1/messages");
    expect(record.status).toBe(200);
    expect(record.model).toBe("GLM-5.4");
    expect(record.bodyKeys).toEqual(["model", "stream", "messages"]);
    expect(record.reqHeaders["x-api-key"]).toMatch(/^<redacted len=\d+>$/);
    expect(record.reqHeaders.authorization).toMatch(/^<redacted len=\d+>$/);
    expect(record.reqBody).toBeUndefined();
    expect(record.reqBodySha256).toMatch(/^[0-9a-f]{64}$/);
    expect(readFileSync(path, "utf8").trim().split("\n")).toHaveLength(1);
  });

  it("logs the full body only when withBody is set", async () => {
    const upstream = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    });
    servers.push(upstream);
    const upstreamUrl = await listen(upstream);
    const { log } = tempLog();
    const capture = createReverseCaptureServer(upstreamUrl, { log, withBody: true });
    servers.push(capture);
    const captureUrl = await listen(capture);
    const recorded = nextRecord(log);

    await fetch(`${captureUrl}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"model":"glm-5.4","max_tokens":8}',
    });

    const record = await recorded;
    expect(record.reqBody).toBe('{"model":"glm-5.4","max_tokens":8}');
  });
});
