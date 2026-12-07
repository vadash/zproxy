import { spawn } from "node:child_process";
import { createLogger } from "../src/log";
import { needsNodeEnvProxyReexec } from "../src/outbound-proxy";
import { createOpencodeProxyServer } from "../src/opencode-provider";
import {
  OpencodeQuotaAuthError,
  createOpencodeQuota,
} from "../src/opencode-quota";
import { resolveOpencodeUserAgent } from "../src/opencode-user-agent";
import { createSourceAllowList, type SourceAllowList } from "../src/source-allowlist";
import { parseBindTarget } from "../src/zcode-contract";

const logger = createLogger("opencode", "OPENCODE_LOG");
const DEFAULT_UPSTREAM_BASE = "https://opencode.ai/inference/go";

const argv = process.argv.slice(2);
const target = argv.length === 1 ? parseBindTarget(argv[0]) : null;
if (target === null) {
  console.error(`usage: npm run opencode IP:PORT   (got: ${argv.join(" ")})`);
  process.exit(1);
}
const { host, port } = target;

const apiKey = process.env.OPENCODE_API_KEY?.trim() ?? "";
const clientKey = process.env.ZPROXY_KEY?.trim() ?? "";
if (apiKey === "") fail("OPENCODE_API_KEY is required (server-side opencode.ai key)");
if (clientKey.length < 16) fail("ZPROXY_KEY is required and must be at least 16 characters");

function fail(message: string): never {
  console.error(`[opencode] ${message}`);
  process.exit(1);
}

// Node's fetch ignores HTTP(S)_PROXY unless NODE_USE_ENV_PROXY is set before
// process start, so re-exec once when an outbound proxy is configured.
if (needsNodeEnvProxyReexec(process.env)) {
  console.log("outbound proxy configured: re-exec with NODE_USE_ENV_PROXY=1");
  const child = spawn(process.execPath, [...process.execArgv, ...process.argv.slice(1)], {
    stdio: "inherit",
    env: { ...process.env, NODE_USE_ENV_PROXY: "1" },
  });
  child.on("exit", (code, signal) => {
    process.exitCode = code ?? (signal ? 1 : 0);
  });
} else {
  void startup();
}

async function startup(): Promise<void> {
  let allowList: SourceAllowList;
  try {
    allowList = createSourceAllowList(process.env.ZPROXY_ALLOW_CIDRS);
  } catch (err) {
    fail(`invalid ZPROXY_ALLOW_CIDRS: ${err instanceof Error ? err.message : String(err)}`);
  }

  const userAgent = resolveOpencodeUserAgent();
  logger.state(`user-agent ${userAgent.value} (${userAgent.source})`);

  const upstreamBase = process.env.OPENCODE_UPSTREAM_BASE || DEFAULT_UPSTREAM_BASE;
  const quota = createOpencodeQuota({
    apiKey,
    usageUrl: process.env.OPENCODE_USAGE_URL || undefined,
  });

  try {
    await quota.start();
  } catch (err) {
    if (err instanceof OpencodeQuotaAuthError) {
      fail(`usage endpoint rejected OPENCODE_API_KEY: ${err.message}`);
    }
    fail(`usage check failed at startup: ${err instanceof Error ? err.message : String(err)}`);
  }

  const server = createOpencodeProxyServer({
    clientKey,
    apiKey,
    userAgent: userAgent.value,
    allowList,
    quota,
    upstreamBase,
  });

  server.on("error", (err) => {
    quota.stop();
    console.error(`[opencode] listen failed: ${err.message}`);
    process.exit(1);
  });

  server.listen(port, host, () => {
    const displayHost = host.includes(":") ? `[${host}]` : host;
    console.log(`opencode go proxy: http://${displayHost}:${port}/v1  ->  ${upstreamBase}`);
    console.log(`models: deepseek-v4.1-flash, muse-spark-1.3-contributor`);
    console.log(`allowlist: ${allowList.cidrs.join(", ")}`);
    console.log("LAN only: there is no TLS. Clients send Authorization: Bearer <ZPROXY_KEY>.");
    console.log("The opencode.ai key stays in this process; client credentials are never forwarded.");
    console.log("OPENCODE_LOG=debug logs one line per request; OPENCODE_LOG=off silences diagnostics.");
  });
}
