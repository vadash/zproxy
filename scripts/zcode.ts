import { spawn, execFileSync } from "node:child_process";
import { createZcodeProvider } from "../src/zcode-server";
import { createProviderServer } from "../src/provider";
import { ZCODE_SET_HEADERS } from "../src/zcode-headers";
import { zcodeSigningMode } from "../src/zcode-signing";
import { startZcodeBalancePolling } from "../src/zcode-balance";
import { enforceZcodeContract, parseBindTarget, parseProxyArgs } from "../src/zcode-contract";
import { needsNodeEnvProxyReexec } from "../src/outbound-proxy";
import { createSourceAllowList, type SourceAllowList } from "../src/source-allowlist";
import { parseZcodeCredential } from "../src/zcode-signing";

const argv = process.argv.slice(2);
const { bindArg, ignoreContract } = parseProxyArgs(argv);
const target = bindArg === undefined ? null : parseBindTarget(bindArg);
if (!target || argv.filter((arg) => arg !== "--ignore-contract").length > 1) {
  console.error(`usage: npm run zcode [--ignore-contract] IP:PORT   (got: ${argv.join(" ")})`);
  process.exit(1);
}
const { host, port } = target;

// Node's fetch ignores HTTP(S)_PROXY unless NODE_USE_ENV_PROXY is enabled
// before process start (the global dispatcher is configured at bootstrap).
// On hosts whose egress requires the system proxy, every outbound fetch —
// gateway, signing gate, handshake, balance poll — fails with
// "TypeError: fetch failed". Re-exec once with the flag set; NO_PROXY is
// still honored by the env-proxy support itself.
if (needsNodeEnvProxyReexec(process.env)) {
  console.log("outbound proxy configured: re-exec with NODE_USE_ENV_PROXY=1");
  const child = spawn(
    process.execPath,
    [...process.execArgv, ...process.argv.slice(1)],
    { stdio: "inherit", env: { ...process.env, NODE_USE_ENV_PROXY: "1" } },
  );
  child.on("exit", (code, signal) => {
    process.exitCode = code ?? (signal ? 1 : 0);
  });
} else {
  startup();
}

function startup(): void {
  // Fail fast on a drifted ZCode bundle before touching the port or listening.
  enforceZcodeContract(ignoreContract);

  const gatewayBase =
    process.env.ZCODE_GATEWAY_BASE ?? "https://zcode.z.ai/api/v1/ultra/anthropic";

  const clientKey = process.env.ZPROXY_KEY?.trim() ?? "";
  if (clientKey.length < 16) {
    console.error("ZPROXY_KEY is required and must be at least 16 characters");
    process.exit(1);
  }

  const upstreamKey = process.env.ZCODE_API_KEY?.trim() ?? "";
  if (!upstreamKey) {
    console.error("ZCODE_API_KEY is required");
    process.exit(1);
  }
  if (parseZcodeCredential(upstreamKey) === null) {
    console.error(
      "ZCODE_API_KEY must be a coding-plan key (<id>.<secret>) or a project-access token",
    );
    process.exit(1);
  }

  let allowList: SourceAllowList;
  try {
    allowList = createSourceAllowList(process.env.ZPROXY_ALLOW_CIDRS);
  } catch (err) {
    console.error(`ZPROXY_ALLOW_CIDRS is invalid: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }

  /** Windows only: PID of the process listening on the bind port, or null. */
  function pidOnPort(): string | null {
    try {
      const out = execFileSync(
        "netstat", ["-ano", "-p", "TCP"],
        { encoding: "utf8", timeout: 10_000 },
      );
      for (const line of out.split("\n")) {
        // TCP    0.0.0.0:8787    ...    LISTENING    12345
        const m = line.trim().match(new RegExp(`^TCP\\s+\\S+:${port}\\s+\\S+\\s+LISTENING\\s+(\\d+)$`));
        if (m) return m[1];
      }
    } catch {
      // netstat unavailable/failed — fall through to the normal listen error.
    }
    return null;
  }

  const stalePid = pidOnPort();
  if (stalePid !== null) {
    execFileSync("taskkill", ["/PID", stalePid, "/F"], { stdio: "ignore" });
    console.log(`port ${port}: closed previous instance (pid ${stalePid})`);
  } else {
    console.log(`port ${port}: clean`);
  }

  const provider = createZcodeProvider(gatewayBase, { clientKey, upstreamKey, allowList });
  createProviderServer(provider).listen(port, host, () => {
    console.log(`zcode signing proxy: http://${formatHost(host)}:${port}  ->  ${gatewayBase}`);
    console.log("client authentication: x-api-key or Authorization: Bearer must match ZPROXY_KEY.");
    console.log(`source allowlist: ${allowList.cidrs.join(", ")}`);
    console.log("upstream authentication: server-held ZCODE_API_KEY; client credentials are ignored.");
    const mode = zcodeSigningMode();
    console.log(
      `signing: ${mode}${mode === "auto" ? " (per-key feature gate)" : " (ZCODE_SIGNING)"}`,
    );
    console.log("ZCODE_LOG=debug logs one line per request; ZCODE_LOG=off silences diagnostics.");
    console.log("Resolved ZCode identity headers:");
    for (const [name, value] of Object.entries(ZCODE_SET_HEADERS)) console.log(`  ${name}: ${value}`);
    startZcodeBalancePolling();
  });
}

/** IPv6 literals need brackets inside a URL. */
function formatHost(value: string): string {
  return value.includes(":") ? `[${value}]` : value;
}
