/**
 * ZCode request capture: run the real desktop client against a local capture
 * proxy and dump its upstream requests, so the stealth header set here can be
 * re-checked on every model release.
 *
 *   npm run zcode:capture                       reverse mode, launches ZCode
 *   npm run zcode:capture -- --no-launch        only run the proxy
 *   npm run zcode:capture -- --mitm             HTTPS MITM mode (CA + env)
 *   npm run zcode:capture -- --install-ca       trust the CA in CurrentUser
 *   npm run zcode:capture -- --diff FILE        compare a capture with ours
 *
 * Reverse mode sets `ZCODE_BASE_URL`/`ZCODE_ENDPOINT_ORIGIN` to a local HTTP
 * origin: the bundle accepts http here, so no certificate is needed and
 * every zcode-origin call is captured in plaintext. MITM mode intercepts
 * other origins (api.z.ai) with a generated CA; the launch env disables
 * Node's certificate verification and points Chromium at the proxy.
 *
 * Close ZCode before launching so the new environment takes effect.
 */

import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import {
  CaptureLog,
  captureLaunchEnv,
  createMitmCaptureServer,
  createReverseCaptureServer,
  defaultCaptureLog,
  defaultCaDir,
  diffCaptureHeaders,
  ensureCaptureCa,
  resetProviderRefreshBackoff,
  resolveZcodeExe,
  seedProviderCatalogs,
  type CaptureRecord,
} from "../src/zcode-capture";

interface Args {
  mitm: boolean;
  launch: boolean;
  installCa: boolean;
  port: number;
  upstream: string;
  out: string;
  withBody: boolean;
  keepProviderCache: boolean;
  diff: string | null;
}

function parseArgs(argv: readonly string[]): Args {
  const args: Args = {
    mitm: false,
    launch: true,
    installCa: false,
    port: 8899,
    upstream: "https://zcode.z.ai",
    out: defaultCaptureLog(),
    withBody: false,
    keepProviderCache: false,
    diff: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--mitm") args.mitm = true;
    else if (arg === "--no-launch") args.launch = false;
    else if (arg === "--install-ca") args.installCa = true;
    else if (arg === "--with-body") args.withBody = true;
    else if (arg === "--keep-provider-cache") args.keepProviderCache = true;
    else if (arg === "--port") args.port = Number(argv[++i]);
    else if (arg === "--upstream") args.upstream = argv[++i] ?? args.upstream;
    else if (arg === "--out") args.out = argv[++i] ?? args.out;
    else if (arg === "--diff") args.diff = argv[++i] ?? null;
    else {
      console.error(`unknown argument: ${arg}`);
      process.exit(2);
    }
  }
  if (!Number.isInteger(args.port) || args.port < 1 || args.port > 65535) {
    console.error("--port must be 1-65535");
    process.exit(2);
  }
  return args;
}

/** Reads a JSONL capture file, ignoring torn trailing lines. */
function readCaptures(path: string): CaptureRecord[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .flatMap((line) => {
      try {
        return [JSON.parse(line) as CaptureRecord];
      } catch {
        return [];
      }
    });
}

/** Prints the stealth diff for the newest captured model request. */
function printDiff(path: string): void {
  const records = readCaptures(path).filter(
    (r) => r.method === "POST" && r.path.endsWith("/v1/messages") && r.model !== undefined,
  );
  const last = records.at(-1);
  if (last === undefined) {
    console.error(`no POST /v1/messages capture with a model in ${path}`);
    process.exit(1);
  }
  const diff = diffCaptureHeaders(last.reqHeaders);
  console.log(`capture: ${last.ts} ${last.host}${last.path}`);
  console.log(`model:   ${last.model}  body keys: ${(last.bodyKeys ?? []).join(", ")}`);
  console.log("\nreal client headers:");
  for (const [name, value] of Object.entries(last.reqHeaders).sort()) {
    console.log(`  ${name}: ${value}`);
  }
  console.log("\nmissing from our proxy:");
  console.log(diff.missingFromProxy.length === 0 ? "  (none)" : diff.missingFromProxy.map((n) => `  ${n}`).join("\n"));
  console.log("\nextra in our proxy:");
  console.log(diff.extraInProxy.length === 0 ? "  (none)" : diff.extraInProxy.map((n) => `  ${n}`).join("\n"));
  console.log("\nstatic value differences:");
  console.log(
    diff.valueDiffs.length === 0
      ? "  (none)"
      : diff.valueDiffs.map((d) => `  ${d.name}: client=${d.captured} proxy=${d.proxy}`).join("\n"),
  );
}

function main(): void {
  const args = parseArgs(process.argv.slice(2));
  if (args.diff !== null) {
    printDiff(args.diff);
    return;
  }

  const log = new CaptureLog(args.out);
  const options = { log, withBody: args.withBody };
  const servers: http.Server[] = [];
  let caFile = "";

  const ready = (async () => {
    let server: http.Server;
    if (args.mitm) {
      caFile = ensureCaptureCa(defaultCaDir()).caFile;
      server = await createMitmCaptureServer(options);
    } else {
      server = createReverseCaptureServer(args.upstream, options);
    }
    const listening = Promise.withResolvers<void>();
    server.once("error", listening.reject);
    server.listen(args.port, "127.0.0.1", listening.resolve);
    await listening.promise;
    servers.push(server);
    return server;
  })();

  void ready.then((server) => {
    const address = server.address();
    if (address === null || typeof address === "string") {
      throw new Error("capture server did not expose a port");
    }
    const port = address.port;
    const proxyUrl = `http://127.0.0.1:${port}`;
    console.log(`capture mode: ${args.mitm ? "mitm" : "reverse"}`);
    console.log(`listening:    ${proxyUrl}`);
    if (args.mitm) console.log(`upstream:     any CONNECT target (CA: ${caFile})`);
    else console.log(`upstream:     ${args.upstream}`);
    console.log(`capture log:  ${args.out}`);
    if (args.withBody) console.log("bodies:       logged in full (chat content)");
    else console.log("bodies:       hashed only (use --with-body for full text)");

    if (!args.keepProviderCache) {
      const seeded = seedProviderCatalogs();
      const reset = resetProviderRefreshBackoff();
      console.log(
        `provider cache: seeded ${seeded.length} endpoint catalog(s), reset ${reset.length} refresh backoff file(s)`,
      );
    }

    if (args.mitm && args.installCa) {
      try {
        execFileSync("certutil", ["-user", "-addstore", "Root", caFile], { stdio: "ignore" });
        console.log(`installed:    CA in CurrentUser\\Root (${caFile})`);
      } catch (err) {
        console.error(`CA install failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (!args.launch) {
      console.log("\nstart ZCode with:");
      if (args.mitm) {
        console.log(`  HTTPS_PROXY=${proxyUrl} NODE_USE_ENV_PROXY=1`);
        console.log(`  NODE_EXTRA_CA_CERTS=${caFile} NODE_TLS_REJECT_UNAUTHORIZED=0`);
      } else {
        console.log(`  ZCODE_BASE_URL=${proxyUrl} ZCODE_ENDPOINT_ORIGIN=${proxyUrl}`);
      }
      console.log("\nor send a request through the proxy yourself.");
      return;
    }

    const exe = resolveZcodeExe();
    const env = captureLaunchEnv(caFile, proxyUrl, args.mitm ? undefined : proxyUrl);
    const appArgs = args.mitm
      ? [`--proxy-server=${proxyUrl}`, "--ignore-certificate-errors"]
      : [];
    console.log(`launching:    ${exe}`);
    const child = spawn(exe, appArgs, { env, stdio: "ignore" });
    child.on("exit", (code) => {
      console.log(`ZCode exited (${code ?? "signal"}); capture log: ${args.out}`);
      for (const server of servers) server.close();
      log.close();
    });
    child.on("error", (err) => {
      console.error(`launch failed: ${err.message}`);
      for (const server of servers) server.close();
      log.close();
      process.exitCode = 1;
    });
  });

  const shutdown = () => {
    for (const server of servers) server.close();
    log.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main();
