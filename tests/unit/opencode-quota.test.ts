import { afterEach, describe, expect, it, vi } from "vitest";
import {
  OpencodeQuotaAuthError,
  createOpencodeQuota,
  evaluateOpencodeQuota,
  opencodeMonthlyCeiling,
  parseOpencodeQuotaSnapshot,
  type OpencodeQuotaSnapshot,
} from "../../src/opencode-quota";
import {
  OPENCODE_DEEPSEEK_MODEL,
  OPENCODE_MUSE_MODEL,
} from "../../src/opencode-models";

const NOW = Date.parse("2026-12-09T12:00:00Z");
const DAY = 24 * 60 * 60 * 1000;

function snapshot(overrides: {
  rolling?: Partial<OpencodeQuotaSnapshot["rolling"]>;
  weekly?: Partial<OpencodeQuotaSnapshot["weekly"]>;
  monthly?: Partial<OpencodeQuotaSnapshot["monthly"]>;
} = {}): OpencodeQuotaSnapshot {
  return {
    rolling: { status: "ok", percent: 10, resetsAt: new Date(NOW + 3600_000).toISOString(), ...overrides.rolling },
    weekly: { status: "ok", percent: 20, resetsAt: new Date(NOW + 2 * DAY).toISOString(), ...overrides.weekly },
    monthly: {
      status: "ok",
      percent: 30,
      resetsAt: new Date(NOW + 5 * DAY).toISOString(),
      ...overrides.monthly,
    },
  };
}

describe("monthly ceiling", () => {
  it("matches the worked examples", () => {
    expect(opencodeMonthlyCeiling(5)).toBe(85);
    expect(opencodeMonthlyCeiling(1)).toBe(97);
    expect(opencodeMonthlyCeiling(20)).toBe(50);
    expect(opencodeMonthlyCeiling(0)).toBe(100);
  });

  it("clamps beyond twenty days at fifty", () => {
    expect(opencodeMonthlyCeiling(25)).toBe(50);
  });
});

describe("usage parser", () => {
  it("accepts the documented usage envelope", () => {
    expect(parseOpencodeQuotaSnapshot({ usage: snapshot() })).toEqual(snapshot());
  });

  it("accepts a bare meter object", () => {
    expect(parseOpencodeQuotaSnapshot(snapshot())).toEqual(snapshot());
  });
});

describe("quota eligibility", () => {
  it("admits all three meters below their strict thresholds", () => {
    const snap = snapshot({ monthly: { percent: 84 } });
    expect(evaluateOpencodeQuota(snap, NOW, NOW, OPENCODE_DEEPSEEK_MODEL)).toBeNull();
  });

  it("admits exactly 74 percent and rejects 75", () => {
    expect(
      evaluateOpencodeQuota(
        snapshot({ rolling: { percent: 74 } }),
        NOW,
        NOW,
        OPENCODE_DEEPSEEK_MODEL,
      ),
    ).toBeNull();
    expect(
      evaluateOpencodeQuota(
        snapshot({ rolling: { percent: 75 } }),
        NOW,
        NOW,
        OPENCODE_DEEPSEEK_MODEL,
      )?.code,
    ).toBe("quota_rolling");
    expect(
      evaluateOpencodeQuota(
        snapshot({ weekly: { percent: 75 } }),
        NOW,
        NOW,
        OPENCODE_DEEPSEEK_MODEL,
      )?.code,
    ).toBe("quota_weekly");
    expect(
      evaluateOpencodeQuota(
        snapshot({ monthly: { percent: 85 } }),
        NOW,
        NOW,
        OPENCODE_DEEPSEEK_MODEL,
      )?.code,
    ).toBe("quota_monthly");
  });

  it("reports the gate with the furthest clear time", () => {
    const snap = snapshot({
      rolling: { percent: 90, resetsAt: new Date(NOW + 3600_000).toISOString() },
      weekly: { percent: 90, resetsAt: new Date(NOW + 2 * 3600_000).toISOString() },
      monthly: { percent: 90 },
    });

    const denial = evaluateOpencodeQuota(snap, NOW, NOW, OPENCODE_DEEPSEEK_MODEL);
    expect(denial?.code).toBe("quota_monthly");
    expect(denial?.retryAfterSeconds).toBe(2 * 24 * 3600);
  });

  it("breaks a clear-time tie in rolling, weekly, monthly order", () => {
    const reset = new Date(NOW + 3600_000).toISOString();
    const snap = snapshot({
      rolling: { percent: 90, resetsAt: reset },
      weekly: { percent: 90, resetsAt: reset },
      monthly: { percent: 99, resetsAt: reset },
    });

    expect(evaluateOpencodeQuota(snap, NOW, NOW, OPENCODE_DEEPSEEK_MODEL)?.code).toBe(
      "quota_rolling",
    );
  });

  it("clears monthly at the first daily step where the ceiling exceeds usage", () => {
    const snap = snapshot({
      monthly: { percent: 85, resetsAt: new Date(NOW + 5 * DAY).toISOString() },
    });

    const denial = evaluateOpencodeQuota(snap, NOW, NOW, OPENCODE_DEEPSEEK_MODEL);
    expect(denial?.code).toBe("quota_monthly");
    expect(denial?.retryAfterSeconds).toBe(24 * 3600);
  });

  it("treats a non-ok meter as quota unavailable", () => {
    const snap = snapshot({ weekly: { status: "error" } });

    expect(evaluateOpencodeQuota(snap, NOW, NOW, OPENCODE_DEEPSEEK_MODEL)).toMatchObject({
      code: "quota_unavailable",
      retryAfterSeconds: 5,
    });
  });

  it("treats a missing snapshot as quota unavailable", () => {
    expect(evaluateOpencodeQuota(null, null, NOW, OPENCODE_DEEPSEEK_MODEL)).toMatchObject({
      code: "quota_unavailable",
      retryAfterSeconds: 5,
    });
  });

  it("goes stale after ten minutes without a successful poll", () => {
    const snap = snapshot();
    expect(evaluateOpencodeQuota(snap, NOW - 600_000, NOW, OPENCODE_DEEPSEEK_MODEL)).toBeNull();
    expect(
      evaluateOpencodeQuota(snap, NOW - 600_001, NOW, OPENCODE_DEEPSEEK_MODEL)?.code,
    ).toBe("quota_unavailable");
  });

  it("denies DeepSeek in a peak window and lets Muse through", () => {
    const peak = Date.parse("2026-12-07T02:00:00Z");
    const snap = snapshot({ monthly: { resetsAt: new Date(peak + 5 * DAY).toISOString() } });

    expect(evaluateOpencodeQuota(snap, peak, peak, OPENCODE_DEEPSEEK_MODEL)).toMatchObject({
      code: "peak_hours",
      retryAfterSeconds: 7200,
      resetsAt: "2026-12-07T04:00:00.000Z",
    });
    expect(evaluateOpencodeQuota(snap, peak, peak, OPENCODE_MUSE_MODEL)).toBeNull();
  });

  it("checks peak before a missing or stale snapshot", () => {
    const peak = Date.parse("2026-12-07T02:00:00Z");

    expect(evaluateOpencodeQuota(null, null, peak, OPENCODE_DEEPSEEK_MODEL)?.code).toBe(
      "peak_hours",
    );
    expect(
      evaluateOpencodeQuota(
        snapshot({ monthly: { percent: 1 } }),
        peak - 700_000,
        peak,
        OPENCODE_DEEPSEEK_MODEL,
      )?.code,
    ).toBe("peak_hours");
  });
});

describe("quota poller", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  function quotaFetch(value: unknown, status = 200): typeof fetch {
    return vi.fn(async () => new Response(JSON.stringify(value), { status })) as unknown as typeof fetch;
  }

  it("starts with one successful poll and exposes the snapshot", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const fetchImpl = quotaFetch(snapshot());
    const quota = createOpencodeQuota({
      apiKey: "test-key",
      fetch: fetchImpl,
      usageUrl: "https://usage.invalid/v1/usage",
    });

    await expect(quota.start()).resolves.toMatchObject({ rolling: { percent: 10 } });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(quota.check(OPENCODE_DEEPSEEK_MODEL, new Date(NOW))).toBeNull();
    quota.stop();
  });

  it("rejects startup on 401 as an auth error", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const quota = createOpencodeQuota({
      apiKey: "test-key",
      fetch: quotaFetch({ error: "nope" }, 401),
    });

    await expect(quota.start()).rejects.toBeInstanceOf(OpencodeQuotaAuthError);
    quota.stop();
  });

  it("rejects an invalid snapshot at startup", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const quota = createOpencodeQuota({
      apiKey: "test-key",
      fetch: quotaFetch({ rolling: { status: "ok" } }),
    });

    await expect(quota.start()).rejects.toThrow(/snapshot/i);
    quota.stop();
  });

  it("polls every 300 seconds after startup", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const fetchImpl = quotaFetch(snapshot());
    const quota = createOpencodeQuota({ apiKey: "test-key", fetch: fetchImpl });

    await quota.start();
    await vi.advanceTimersByTimeAsync(300_000);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    quota.stop();
  });

  it("debounces a post-completion refresh by five seconds", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const fetchImpl = quotaFetch(snapshot());
    const quota = createOpencodeQuota({ apiKey: "test-key", fetch: fetchImpl });

    await quota.start();
    quota.noteCompleted();
    quota.noteCompleted();
    await vi.advanceTimersByTimeAsync(4_999);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    quota.stop();
  });

  it("keeps the last snapshot through a failed poll, then goes unavailable when stale", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(snapshot()), { status: 200 }))
      .mockRejectedValue(new Error("network down")) as unknown as typeof fetch;
    const quota = createOpencodeQuota({ apiKey: "test-key", fetch: fetchImpl });

    await quota.start();
    await vi.advanceTimersByTimeAsync(300_000);
    expect(quota.check(OPENCODE_DEEPSEEK_MODEL, new Date(NOW + 300_000))).toBeNull();

    vi.setSystemTime(NOW + 300_000 + 600_001);
    expect(
      quota.check(OPENCODE_DEEPSEEK_MODEL, new Date(NOW + 300_000 + 600_001))?.code,
    ).toBe("quota_unavailable");
    quota.stop();
  });

  it("stops its timers", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
    const fetchImpl = quotaFetch(snapshot());
    const quota = createOpencodeQuota({ apiKey: "test-key", fetch: fetchImpl });

    await quota.start();
    quota.stop();
    await vi.advanceTimersByTimeAsync(600_000);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});
