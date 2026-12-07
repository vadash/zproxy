import { describe, expect, it } from "vitest";
import {
  OPENCODE_DEEPSEEK_MODEL,
  OPENCODE_MUSE_MODEL,
  isDeepseekModel,
  isOpencodeModel,
  isPeakHour,
  modelsCatalog,
  nextOffPeak,
} from "../../src/opencode-models";

describe("opencode models", () => {
  it("exposes exactly the two supported model ids", () => {
    expect(modelsCatalog()).toEqual([
      { id: OPENCODE_DEEPSEEK_MODEL, object: "model" },
      { id: OPENCODE_MUSE_MODEL, object: "model" },
    ]);
    expect(isOpencodeModel(OPENCODE_DEEPSEEK_MODEL)).toBe(true);
    expect(isOpencodeModel(OPENCODE_MUSE_MODEL)).toBe(true);
    expect(isOpencodeModel("deepseek-v4.1")).toBe(false);
  });

  it("marks only DeepSeek as peak-limited", () => {
    expect(isDeepseekModel(OPENCODE_DEEPSEEK_MODEL)).toBe(true);
    expect(isDeepseekModel(OPENCODE_MUSE_MODEL)).toBe(false);
  });
});

describe("deepseek peak windows", () => {
  it("denies weekdays 01:00-04:00 and 06:00-10:00 UTC", () => {
    expect(isPeakHour(new Date("2026-12-07T01:00:00Z"))).toBe(true);
    expect(isPeakHour(new Date("2026-12-07T03:59:59Z"))).toBe(true);
    expect(isPeakHour(new Date("2026-12-07T04:00:00Z"))).toBe(false);
    expect(isPeakHour(new Date("2026-12-07T06:00:00Z"))).toBe(true);
    expect(isPeakHour(new Date("2026-12-07T09:59:59Z"))).toBe(true);
    expect(isPeakHour(new Date("2026-12-07T10:00:00Z"))).toBe(false);
  });

  it("has no holiday exception and ignores weekends", () => {
    expect(isPeakHour(new Date("2026-12-25T02:00:00Z"))).toBe(true);
    expect(isPeakHour(new Date("2026-12-12T02:00:00Z"))).toBe(false);
  });

  it("points to the end of the current window", () => {
    expect(nextOffPeak(new Date("2026-12-09T02:00:00Z")).toISOString()).toBe(
      "2026-12-09T04:00:00.000Z",
    );
    expect(nextOffPeak(new Date("2026-12-09T07:30:00Z")).toISOString()).toBe(
      "2026-12-09T10:00:00.000Z",
    );
  });

  it("points to the next weekday window when off-peak", () => {
    expect(nextOffPeak(new Date("2026-12-09T04:00:00Z")).toISOString()).toBe(
      "2026-12-09T06:00:00.000Z",
    );
    expect(nextOffPeak(new Date("2026-12-11T10:00:00Z")).toISOString()).toBe(
      "2026-12-14T01:00:00.000Z",
    );
    expect(nextOffPeak(new Date("2026-12-12T12:00:00Z")).toISOString()).toBe(
      "2026-12-14T01:00:00.000Z",
    );
  });
});
