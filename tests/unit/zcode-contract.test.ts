import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ZCODE_PINNED_CONSTANTS,
  checkZcodeContract,
  enforceZcodeContract,
  missingConstants,
  parseBindTarget,
  parseProxyArgs,
  resolveZcodeBundlePath,
} from "../../src/zcode-contract";

/** Fake bundle content: every pinned constant on its own line. */
function bundleContent(without?: string): string {
  return ZCODE_PINNED_CONSTANTS
    .filter((c) => c.value !== without)
    .map((c) => c.value)
    .join("\n");
}

const tempDirs: string[] = [];

/** Temp bundle file with the given content; removed in afterEach. */
function writeBundle(content: string): string {
  const dir = mkdtempSync(join(tmpdir(), "zcode-contract-"));
  tempDirs.push(dir);
  const path = join(dir, "zcode.cjs");
  writeFileSync(path, content, "utf8");
  return path;
}

/** Records console.error lines and turns process.exit into a recorded code. */
function captureErrorsAndExit(): { errors: string[]; exitCode: number | undefined } {
  const state = { errors: [] as string[], exitCode: undefined as number | undefined };
  vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
    state.errors.push(args.map(String).join(" "));
  });
  vi.spyOn(process, "exit").mockImplementation((code) => {
    state.exitCode = code;
    return undefined as never;
  });
  return state;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("parseProxyArgs", () => {
  it("accepts the flag after the bind target", () => {
    expect(parseProxyArgs(["0.0.0.0:9000", "--ignore-contract"]))
      .toEqual({ bindArg: "0.0.0.0:9000", ignoreContract: true });
  });

  it("accepts the flag before the bind target", () => {
    expect(parseProxyArgs(["--ignore-contract", "127.0.0.1:9000"]))
      .toEqual({ bindArg: "127.0.0.1:9000", ignoreContract: true });
  });

  it("honors ZCODE_IGNORE_CONTRACT=1 without the flag", () => {
    vi.stubEnv("ZCODE_IGNORE_CONTRACT", "1");
    expect(parseProxyArgs([])).toEqual({ bindArg: undefined, ignoreContract: true });
  });

  it("defaults to no bind target and no ignore", () => {
    vi.stubEnv("ZCODE_IGNORE_CONTRACT", "");
    expect(parseProxyArgs([])).toEqual({ bindArg: undefined, ignoreContract: false });
  });
});

describe("parseBindTarget", () => {
  it("accepts loopback, wildcard, and LAN addresses", () => {
    expect(parseBindTarget("127.0.0.1:8787")).toEqual({ host: "127.0.0.1", port: 8787 });
    expect(parseBindTarget("0.0.0.0:8888")).toEqual({ host: "0.0.0.0", port: 8888 });
    expect(parseBindTarget("192.168.1.5:8787")).toEqual({ host: "192.168.1.5", port: 8787 });
  });

  it("accepts a bracketed IPv6 literal", () => {
    expect(parseBindTarget("[::1]:8787")).toEqual({ host: "::1", port: 8787 });
  });

  it("rejects a missing host, a missing port, and an invalid port", () => {
    for (const value of [
      "127.0.0.1",
      ":8787",
      "127.0.0.1:",
      "127.0.0.1:0",
      "127.0.0.1:65536",
      "127.0.0.1:abc",
    ]) {
      expect(parseBindTarget(value)).toBeNull();
    }
  });
});

describe("missingConstants", () => {
  it("passes when every pinned constant is present", () => {
    expect(missingConstants(bundleContent())).toEqual([]);
  });
  it("lists exactly the missing constant", () => {
    const missing = missingConstants(bundleContent("ed25519_priv"));
    expect(missing).toEqual([
      { value: "ed25519_priv", purpose: "HKDF info, private key" },
    ]);
  });
});

describe("checkZcodeContract", () => {
  it("skips with no missing constants when the bundle file is absent", () => {
    const result = checkZcodeContract(join(tmpdir(), "zcode-contract-absent.cjs"));
    expect(result).toEqual({ skipped: true, missing: [] });
  });
});

describe("enforceZcodeContract", () => {
  it("passes silently when all constants are present", () => {
    vi.stubEnv("ZCODE_BUNDLE_PATH", writeBundle(bundleContent()));
    const state = captureErrorsAndExit();
    enforceZcodeContract(false);
    expect(state.errors).toEqual([]);
    expect(state.exitCode).toBeUndefined();
  });

  it("exits 1 and lists the missing constant when the bundle drifted", () => {
    vi.stubEnv("ZCODE_BUNDLE_PATH", writeBundle(bundleContent("VERIFY_APIKEY_EXPIRED")));
    const state = captureErrorsAndExit();
    enforceZcodeContract(false);
    expect(state.exitCode).toBe(1);
    expect(state.errors[0]).toBe("[zcode] CONTRACT CHECK FAILED — ZCode bundle protocol changed:");
    expect(state.errors.some((line) => line.includes("VERIFY_APIKEY_EXPIRED"))).toBe(true);
    expect(state.errors).toContain(
      "[zcode] Starting anyway requires --ignore-contract / ZCODE_IGNORE_CONTRACT=1",
    );
  });

  it("prints the warnings but continues when ignoring is requested", () => {
    vi.stubEnv("ZCODE_BUNDLE_PATH", writeBundle(bundleContent("VERIFY_APIKEY_EXPIRED")));
    const state = captureErrorsAndExit();
    enforceZcodeContract(true);
    expect(state.exitCode).toBeUndefined();
    expect(state.errors.some((line) => line.includes("VERIFY_APIKEY_EXPIRED"))).toBe(true);
    expect(state.errors.some((line) => line.includes("starting anyway"))).toBe(true);
  });

  it("warns once and starts when the bundle is missing", () => {
    const absent = join(tmpdir(), "zcode-contract-absent.cjs");
    vi.stubEnv("ZCODE_BUNDLE_PATH", absent);
    const state = captureErrorsAndExit();
    enforceZcodeContract(false);
    expect(state.exitCode).toBeUndefined();
    expect(state.errors).toHaveLength(1);
    expect(state.errors[0]).toContain(absent);
  });

  it("resolves the bundle path from ZCODE_BUNDLE_PATH", () => {
    vi.stubEnv("ZCODE_BUNDLE_PATH", "D:/apps/zcode.cjs");
    expect(resolveZcodeBundlePath()).toBe("D:/apps/zcode.cjs");
  });
});
