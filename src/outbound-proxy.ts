/**
 * Outbound proxy bootstrap for local Node entry points.
 *
 * Node's built-in fetch ignores HTTP(S)_PROXY unless NODE_USE_ENV_PROXY is
 * set before process start: the global dispatcher is configured at bootstrap
 * and never re-reads process.env. On hosts whose egress requires the system
 * proxy (undici connects directly and times out), every outbound fetch fails
 * with "TypeError: fetch failed". The entry point re-execs once with the
 * flag when an outbound proxy is configured.
 */

/** The outbound proxy env vars Node's env-proxy support honors. */
const PROXY_ENV_VARS = [
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy",
  "ALL_PROXY",
  "all_proxy",
] as const;

/**
 * Whether the process must re-exec with NODE_USE_ENV_PROXY=1: an outbound
 * proxy is configured and env-proxy support is not already enabled.
 */
export function needsNodeEnvProxyReexec(env: NodeJS.ProcessEnv): boolean {
  if (env.NODE_USE_ENV_PROXY) return false;
  for (const name of PROXY_ENV_VARS) {
    const value = env[name];
    if (typeof value === "string" && value.trim()) return true;
  }
  return false;
}
