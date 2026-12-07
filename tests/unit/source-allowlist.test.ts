import { describe, expect, it } from "vitest";
import {
  DEFAULT_ALLOWED_CIDRS,
  createSourceAllowList,
} from "../../src/source-allowlist";

describe("source allowlist", () => {
  it("admits the documented default private ranges", () => {
    const allow = createSourceAllowList();
    expect(allow.allows("127.0.0.1")).toBe(true);
    expect(allow.allows("192.168.1.5")).toBe(true);
    expect(allow.allows("10.1.2.3")).toBe(true);
    expect(allow.allows("172.20.0.1")).toBe(true);
    expect(allow.allows("100.64.0.2")).toBe(true);
    expect(allow.allows("fe80::1")).toBe(true);
    expect(allow.allows("fd00::1")).toBe(true);
  });

  it("rejects a public address", () => {
    expect(createSourceAllowList().allows("203.0.113.10")).toBe(false);
  });

  it("normalizes IPv4-mapped addresses", () => {
    const allow = createSourceAllowList();
    expect(allow.allows("::ffff:127.0.0.1")).toBe(true);
    expect(allow.allows("::ffff:192.168.1.5")).toBe(true);
    expect(allow.allows("::ffff:7f00:1")).toBe(true);
    expect(allow.allows("::ffff:203.0.113.10")).toBe(false);
  });

  it("replaces the defaults when ZPROXY_ALLOW_CIDRS is set", () => {
    const allow = createSourceAllowList("203.0.113.0/24, 198.51.100.7");
    expect(allow.allows("203.0.113.10")).toBe(true);
    expect(allow.allows("198.51.100.7")).toBe(true);
    expect(allow.allows("127.0.0.1")).toBe(false);
    expect(allow.cidrs).toEqual(["203.0.113.0/24", "198.51.100.7"]);
  });

  it("uses the defaults for an undefined or blank value", () => {
    expect(createSourceAllowList("").cidrs).toEqual(DEFAULT_ALLOWED_CIDRS);
    expect(createSourceAllowList("   ").cidrs).toEqual(DEFAULT_ALLOWED_CIDRS);
  });

  it("throws on an invalid CIDR", () => {
    expect(() => createSourceAllowList("not-a-cidr")).toThrow();
    expect(() => createSourceAllowList("10.0.0.0/99")).toThrow();
  });

  it("rejects a missing address", () => {
    expect(createSourceAllowList().allows(null)).toBe(false);
    expect(createSourceAllowList().allows("")).toBe(false);
  });
});
