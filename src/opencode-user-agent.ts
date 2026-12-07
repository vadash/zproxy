/**
 * The OpenCode User-Agent shown upstream.
 *
 * The gateway attributes usage per client agent, so the value is resolved
 * once at startup: an explicit override, then the local omp CLI's version,
 * then a pinned fallback.
 */

import { execFileSync } from "node:child_process";

export const FALLBACK_OPENCODE_USER_AGENT = "omp/19.4.8";

export interface OpencodeUserAgent {
  value: string;
  source: "env" | "omp-version" | "fallback";
}

export interface ResolveOpencodeUserAgentOptions {
  env?: NodeJS.ProcessEnv;
  /** Returns `omp --version` output; tests inject it. */
  run?: (command: string, args: string[]) => string;
}

function defaultRun(command: string, args: string[]): string {
  return execFileSync(command, args, {
    encoding: "utf8",
    timeout: 5_000,
    stdio: ["ignore", "pipe", "ignore"],
    shell: process.platform === "win32",
  });
}

export function resolveOpencodeUserAgent(
  options: ResolveOpencodeUserAgentOptions = {},
): OpencodeUserAgent {
  const env = options.env ?? process.env;
  const override = env.OPENCODE_USER_AGENT?.trim();
  if (override) return { value: override, source: "env" };

  try {
    const output = (options.run ?? defaultRun)("omp", ["--version"]).trim();
    if (/^omp\/\S+$/.test(output)) return { value: output, source: "omp-version" };
  } catch {
    // The CLI is optional; the pinned fallback keeps the gateway working.
  }
  return { value: FALLBACK_OPENCODE_USER_AGENT, source: "fallback" };
}
