import { describe, expect, it } from "vitest";
import {
  FALLBACK_OPENCODE_USER_AGENT,
  resolveOpencodeUserAgent,
} from "../../src/opencode-user-agent";

describe("opencode user agent", () => {
  it("uses OPENCODE_USER_AGENT when set", () => {
    expect(
      resolveOpencodeUserAgent({
        env: { OPENCODE_USER_AGENT: "omp/custom 1" },
        run: () => "omp/9.9.9",
      }),
    ).toEqual({ value: "omp/custom 1", source: "env" });
  });

  it("uses omp --version output matching the omp/<token> shape", () => {
    expect(
      resolveOpencodeUserAgent({
        env: {},
        run: (command, args) => {
          expect(command).toBe("omp");
          expect(args).toEqual(["--version"]);
          return "omp/20.1.2\n";
        },
      }),
    ).toEqual({ value: "omp/20.1.2", source: "omp-version" });
  });

  it("falls back when the version output does not match", () => {
    expect(
      resolveOpencodeUserAgent({ env: {}, run: () => "20.1.2" }),
    ).toEqual({ value: FALLBACK_OPENCODE_USER_AGENT, source: "fallback" });
  });

  it("falls back when the omp command fails", () => {
    expect(
      resolveOpencodeUserAgent({
        env: {},
        run: () => {
          throw new Error("not found");
        },
      }),
    ).toEqual({ value: "omp/19.4.8", source: "fallback" });
  });

  it("treats a blank env override as unset", () => {
    expect(
      resolveOpencodeUserAgent({ env: { OPENCODE_USER_AGENT: "   " }, run: () => "omp/1.0.0" }),
    ).toEqual({ value: "omp/1.0.0", source: "omp-version" });
  });
});
