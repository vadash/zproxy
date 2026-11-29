import { describe, it, expect } from "vitest";
import { needsNodeEnvProxyReexec } from "../../src/outbound-proxy";

describe("outbound-proxy bootstrap", () => {
  it("flags re-exec when a proxy is configured and env-proxy is off", () => {
    expect(needsNodeEnvProxyReexec({ HTTPS_PROXY: "http://127.0.0.1:3080" })).toBe(true);
    expect(needsNodeEnvProxyReexec({ https_proxy: "http://127.0.0.1:3080" })).toBe(true);
    expect(needsNodeEnvProxyReexec({ ALL_PROXY: "socks5://127.0.0.1:3080" })).toBe(true);
    expect(
      needsNodeEnvProxyReexec({ HTTPS_PROXY: "http://a:1", HTTP_PROXY: "http://b:2" }),
    ).toBe(true);
  });

  it("skips re-exec without any proxy configured", () => {
    expect(needsNodeEnvProxyReexec({})).toBe(false);
    expect(needsNodeEnvProxyReexec({ HTTPS_PROXY: "" })).toBe(false);
    expect(needsNodeEnvProxyReexec({ HTTPS_PROXY: "  " })).toBe(false);
  });

  it("skips re-exec when NODE_USE_ENV_PROXY is already set", () => {
    expect(
      needsNodeEnvProxyReexec({
        HTTPS_PROXY: "http://127.0.0.1:3080",
        NODE_USE_ENV_PROXY: "1",
      }),
    ).toBe(false);
  });
});
