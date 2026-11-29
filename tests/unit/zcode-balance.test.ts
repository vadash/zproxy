import { createCipheriv, createHash, randomBytes } from "node:crypto";
import fsModule from "node:fs";
import osModule from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  createZcodeBalancePoller,
  decryptZcodeCredential,
  startZcodeBalancePolling,
} from "../../src/zcode-balance";

const QUOTA_URL = "https://api.z.ai/api/monitor/usage/quota/limit";
const BALANCE_URL_PREFIX = "https://zcode.z.ai/api/v1/zcode-plan/billing/balance?app_version=";

/** Fake credentials used by every poller test. */
const CREDENTIAL = { apiKey: "key-id.key-secret", jwt: "fake-jwt", deviceMid: "device-mid-1" } as const;

// The poller reads the desktop app's store under homedir(); pin the home and
// serve file contents from this map (absent paths read as ENOENT).
const state = vi.hoisted(() => ({
  home: "/home/zcode",
  files: {} as Record<string, string>,
}));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof fsModule>();
  return {
    ...actual,
    readFileSync: (path: Parameters<typeof actual.readFileSync>[0]) => {
      const content = state.files[String(path)];
      if (content === undefined) {
        const err = new Error(`ENOENT: no such file or directory, open ${String(path)}`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      }
      return content;
    },
  };
});

vi.mock("node:os", async (importOriginal) => ({
  ...(await importOriginal<typeof osModule>()),
  homedir: () => state.home,
}));

/** The two store files readZcodeAppCredential reads, under the mocked home. */
const CREDENTIALS_PATH = join(state.home, ".zcode", "v2", "credentials.json");
const TELEMETRY_PATH = join(state.home, ".zcode", "v2", "telemetry-state.json");

/** Encrypts like the desktop app: AES-256-GCM keyed with sha256(secret). */
function encryptFixture(plaintext: string, secret: string): string {
  const key = createHash("sha256").update(secret).digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return `enc:v1:${iv.toString("base64url")}.${cipher.getAuthTag().toString("base64url")}.${ciphertext.toString("base64url")}`;
}

/** Today 12:00 local, in epoch ms: a 5-hour window reset later today. */
const FIVE_H_RESET = (() => {
  const at = new Date();
  at.setHours(12, 0, 0, 0);
  return at.getTime();
})();
/** A weekly window reset four days out, in epoch ms. */
const WEEK_RESET = Date.now() + 4 * 86_400_000;

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** The wall-clock rendering the poller must print for WEEK_RESET. */
const WEEK_RESET_TEXT = (() => {
  const at = new Date(WEEK_RESET);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${MONTHS[at.getMonth()]} ${at.getDate()} ${pad(at.getHours())}:${pad(at.getMinutes())}`;
})();

/** A monitor limits[] window entry; every field overridable. */
function quotaWindow(unit: number, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    type: "CREDIT_LIMIT",
    unit,
    usage: 2000,
    currentValue: 0,
    remaining: 2000,
    percentage: 0,
    nextResetTime: FIVE_H_RESET,
    ...overrides,
  };
}

/** The live-shaped monitor reply: 5-hour window full, weekly at 7% used. */
function defaultQuotaResponse(): Response {
  return quotaResponse([
    quotaWindow(3),
    quotaWindow(6, {
      usage: 10000,
      currentValue: 700,
      remaining: 9300,
      percentage: 7,
      nextResetTime: WEEK_RESET,
    }),
  ]);
}

function quotaResponse(limits: unknown[], envelope: Record<string, unknown> = {}): Response {
  return Response.json({
    code: 200,
    msg: "Operation successful",
    success: true,
    ...envelope,
    data: { limits, level: "lite" },
  });
}

/** A well-formed balances[] bucket in the real wire shape; every field overridable. */
function starterBucket(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    bucket_id: "bucket_1",
    plan_id: "zcode-v3-start-plan-0911-wk",
    show_name: "GLM-5.3-Flash",
    total_units: 300_000_000,
    used_units: 0,
    remaining_units: 300_000_000,
    ...overrides,
  };
}

function balanceResponse(entries: unknown[], envelope: Record<string, unknown> = {}): Response {
  return Response.json({ code: 0, msg: "success", ...envelope, data: { balances: entries } });
}

/** A handler script: serves entries in order, repeating the last one forever. */
function script(...steps: Array<() => Response>): () => Response {
  let index = 0;
  return () => {
    const step = steps[Math.min(index, steps.length - 1)];
    index += 1;
    return step();
  };
}

/** Mocks every fetch: records the call and routes it by URL to its source handler. */
function mockFetch(sources: { quota: () => Response; balance: () => Response }) {
  const calls: { url: string; method: string; headers: Headers }[] = [];
  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input as string;
    calls.push({ url, method: init?.method ?? "GET", headers: new Headers(init?.headers) });
    return url.includes("/api/monitor/usage/quota/limit") ? sources.quota() : sources.balance();
  });
  return { spy, calls };
}

/** Swallows and records console.log lines. */
function captureConsole(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    lines.push(args.map((arg) => String(arg)).join(" "));
  });
  return lines;
}

/** A regex-safe literal for embedding a rendered time in an expectation. */
const asPattern = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  state.files = {};
});

describe("createZcodeBalancePoller", () => {
  it("sends each credential to its own endpoint and prints every segment on the first check", async () => {
    const { calls } = mockFetch({
      quota: defaultQuotaResponse,
      balance: () => balanceResponse([starterBucket()]),
    });
    const lines = captureConsole();

    await createZcodeBalancePoller(CREDENTIAL).check();

    expect(calls).toHaveLength(2);
    const [quotaCall, balanceCall] = calls;
    expect(quotaCall.url).toBe(QUOTA_URL);
    expect(quotaCall.method).toBe("GET");
    expect(quotaCall.headers.get("authorization")).toBe(`Bearer ${CREDENTIAL.apiKey}`);
    expect(quotaCall.headers.get("accept")).toBe("application/json");
    expect(balanceCall.url.startsWith(BALANCE_URL_PREFIX)).toBe(true);
    expect(balanceCall.method).toBe("GET");
    expect(balanceCall.headers.get("authorization")).toBe(`Bearer ${CREDENTIAL.jwt}`);
    expect(balanceCall.headers.get("x-device-mid")).toBe(CREDENTIAL.deviceMid);
    expect(balanceCall.headers.get("x-api-key")).toBeNull();
    expect(balanceCall.headers.get("user-agent")).toMatch(/^ZCode\//);

    const expected = `5H 100% until 12:00, 7D quota 93% until ${WEEK_RESET_TEXT}, starter 100%`;
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(new RegExp(`^\\[zcode\\] \\[\\d{2}:\\d{2}:\\d{2}\\] ${asPattern(expected)}$`));
  });

  it("stays silent while every value is unchanged", async () => {
    const { calls } = mockFetch({ quota: defaultQuotaResponse, balance: () => balanceResponse([starterBucket()]) });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check();
    await poller.check();
    await poller.check();

    expect(calls).toHaveLength(6);
    expect(lines).toHaveLength(1);
  });

  it("prints changed windows and starter percent with percent-point deltas", async () => {
    mockFetch({
      quota: script(
        () => defaultQuotaResponse(),
        () =>
          quotaResponse([
            quotaWindow(3, { percentage: 10 }),
            quotaWindow(6, {
              usage: 10000,
              currentValue: 900,
              remaining: 9100,
              percentage: 9,
              nextResetTime: WEEK_RESET,
            }),
          ]),
      ),
      balance: script(
        () => balanceResponse([starterBucket()]),
        () => balanceResponse([starterBucket({ used_units: 9_000_000, remaining_units: 291_000_000 })]),
      ),
    });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check();
    await poller.check();

    const expected = `5H 90% until 12:00, 7D quota 91% until ${WEEK_RESET_TEXT}, starter 97%. Used since last check: 5H -10%, 7D quota -2%, starter -3%`;
    expect(lines).toHaveLength(2);
    expect(lines[1]).toMatch(new RegExp(`${asPattern(expected)}$`));
  });

  it("prints a window whose only change is its reset time, without a delta", async () => {
    mockFetch({
      quota: script(
        () => defaultQuotaResponse(),
        () =>
          quotaResponse([
            quotaWindow(3, { nextResetTime: FIVE_H_RESET + 3_600_000 }),
            quotaWindow(6, {
              usage: 10000,
              currentValue: 700,
              remaining: 9300,
              percentage: 7,
              nextResetTime: WEEK_RESET,
            }),
          ]),
      ),
      balance: () => balanceResponse([starterBucket()]),
    });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check();
    await poller.check();

    expect(lines).toHaveLength(2);
    expect(lines[1]).not.toMatch(/Used since/);
  });

  it("keeps a failing source silent and prints only the healthy one", async () => {
    mockFetch({
      quota: script(
        () => new Response("boom", { status: 500 }),
        () => defaultQuotaResponse(),
      ),
      balance: script(
        () => balanceResponse([starterBucket({ remaining_units: 150_000_000 })]),
        () => {
          throw new Error("balance endpoint unreachable");
        },
      ),
    });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check(); // quota down: starter only, no error line
    await poller.check(); // quota up, balance down: windows only

    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(new RegExp(`^\\[zcode\\] \\[\\d{2}:\\d{2}:\\d{2}\\] starter 50%$`));
    expect(lines[0]).not.toMatch(/failed/);
    expect(lines[1]).toMatch(
      new RegExp(`^\\[zcode\\] \\[\\d{2}:\\d{2}:\\d{2}\\] 5H 100% until 12:00, 7D quota 93% until ${asPattern(WEEK_RESET_TEXT)}$`),
    );
  });

  it("prints one failure line per poll while both sources fail, then diffs against the last good poll", async () => {
    let mode: "up" | "http503" | "envelope" = "up";
    mockFetch({
      quota: () => {
        if (mode === "http503") return new Response("boom", { status: 503 });
        if (mode === "envelope") return Response.json({ code: 1001, msg: "quota service unavailable" });
        return defaultQuotaResponse();
      },
      balance: () => {
        if (mode !== "up") throw new Error("balance endpoint unreachable");
        return balanceResponse([starterBucket()]);
      },
    });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check(); // values
    mode = "http503";
    await poller.check(); // both down: one line, the windows error first
    mode = "envelope";
    await poller.check(); // both down: the rejected envelope's msg wins
    mode = "up";
    await poller.check(); // recovered, nothing changed anywhere: silent

    expect(lines).toHaveLength(3);
    expect(lines[1]).toMatch(/^\[zcode\] \[\d{2}:\d{2}:\d{2}\] balance check failed: HTTP 503$/);
    expect(lines[2]).toMatch(/^\[zcode\] \[\d{2}:\d{2}:\d{2}\] balance check failed: quota service unavailable$/);
  });

  it("aggregates starter percent from the real total_units/remaining_units fields only", async () => {
    mockFetch({
      quota: () => quotaResponse([]),
      balance: script(
        () =>
          balanceResponse([
            starterBucket({ total_units: 1000, remaining_units: 500 }),
            { number: 1000, remaining: 100 }, // old guessed field names: ignored
            { total_units: "junk", remaining_units: 999 }, // non-numeric units: ignored
          ]),
        () =>
          balanceResponse([
            starterBucket({ bucket_id: "b1", total_units: 1000, remaining_units: 400 }),
            starterBucket({ bucket_id: "b2", total_units: 1000, remaining_units: 800 }),
          ]),
      ),
    });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check();
    await poller.check();

    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/^\[zcode\] \[\d{2}:\d{2}:\d{2}\] starter 50%$/);
    expect(lines[1]).toMatch(/starter 60%\. Used since last check: starter \+10%$/);
  });

  it("parses known window units only, first per unit, with a remaining/usage fallback", async () => {
    mockFetch({
      quota: () =>
        quotaResponse([
          quotaWindow(3, { percentage: undefined, usage: 2000, remaining: 1000 }), // fallback math
          quotaWindow(3, { percentage: 90, nextResetTime: WEEK_RESET }), // duplicate: ignored
          quotaWindow(9), // unknown unit: ignored
        ]),
      balance: () => balanceResponse([]),
    });
    const lines = captureConsole();

    await createZcodeBalancePoller(CREDENTIAL).check();

    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^\[zcode\] \[\d{2}:\d{2}:\d{2}\] 5H 50% until 12:00$/);
  });

  it("omits the reset suffix when the reply advertises no reset time", async () => {
    mockFetch({
      quota: () => quotaResponse([quotaWindow(6, { percentage: 7, nextResetTime: 0 })]),
      balance: () => balanceResponse([starterBucket()]),
    });
    const lines = captureConsole();

    await createZcodeBalancePoller(CREDENTIAL).check();

    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/ 7D quota 93%, starter 100%$/);
  });

  it("treats a successful reply with no usable entries as segment-less, not as an error", async () => {
    mockFetch({
      quota: script(() => defaultQuotaResponse(), () => quotaResponse([])),
      balance: script(() => balanceResponse([starterBucket()]), () => balanceResponse([])),
    });
    const lines = captureConsole();
    const poller = createZcodeBalancePoller(CREDENTIAL);

    await poller.check();
    await poller.check(); // both sources empty: nothing new to say

    expect(lines).toHaveLength(1);
  });

  it("re-reads the app store each poll, picking up a re-link without restart", async () => {
    vi.stubEnv("ZCODE_CREDENTIAL_SECRET", "fixed-secret");
    state.files = {
      [CREDENTIALS_PATH]: JSON.stringify({
        zcodejwttoken: encryptFixture(CREDENTIAL.jwt, "fixed-secret"),
      }),
      [TELEMETRY_PATH]: JSON.stringify({ deviceMid: CREDENTIAL.deviceMid }),
    };
    const { calls } = mockFetch({ quota: defaultQuotaResponse, balance: () => balanceResponse([starterBucket()]) });
    const poller = createZcodeBalancePoller({ ...CREDENTIAL, jwt: "stale-jwt", deviceMid: "stale-mid" });

    await poller.check();
    state.files[CREDENTIALS_PATH] = JSON.stringify({
      zcodejwttoken: encryptFixture("fresh-jwt", "fixed-secret"),
    });
    state.files[TELEMETRY_PATH] = JSON.stringify({ deviceMid: "fresh-mid" });
    await poller.check();

    const balanceCalls = calls.filter((call) => call.url.startsWith(BALANCE_URL_PREFIX));
    expect(balanceCalls).toHaveLength(2);
    expect(balanceCalls[0].headers.get("authorization")).toBe(`Bearer ${CREDENTIAL.jwt}`);
    expect(balanceCalls[0].headers.get("x-device-mid")).toBe(CREDENTIAL.deviceMid);
    expect(balanceCalls[1].headers.get("authorization")).toBe("Bearer fresh-jwt");
    expect(balanceCalls[1].headers.get("x-device-mid")).toBe("fresh-mid");
  });

  it("skips a source entirely when its credential part is empty", async () => {
    const { calls } = mockFetch({
      quota: defaultQuotaResponse,
      balance: () => balanceResponse([starterBucket()]),
    });
    const lines = captureConsole();

    await createZcodeBalancePoller({ ...CREDENTIAL, apiKey: "" }).check();
    await createZcodeBalancePoller({ ...CREDENTIAL, jwt: "", deviceMid: "" }).check();

    expect(calls).toHaveLength(2);
    expect(calls[0].url.startsWith(BALANCE_URL_PREFIX)).toBe(true);
    expect(calls[1].url).toBe(QUOTA_URL);
    expect(lines[0]).toMatch(/starter 100%$/);
    expect(lines[1]).toMatch(/5H 100% until 12:00, 7D quota 93% until/);
  });
});

describe("startZcodeBalancePolling", () => {
  it("does not poll without an api key or a linked app", () => {
    state.files = {};
    vi.stubEnv("ZCODE_API_KEY", "");
    const { spy } = mockFetch({ quota: defaultQuotaResponse, balance: () => balanceResponse([starterBucket()]) });
    const lines = captureConsole();

    expect(startZcodeBalancePolling()).toBeNull();

    expect(spy).not.toHaveBeenCalled();
    expect(lines).toEqual([]);
  });

  it("polls the monitor windows with only the api key set", async () => {
    state.files = {};
    vi.stubEnv("ZCODE_API_KEY", CREDENTIAL.apiKey);
    const { spy, calls } = mockFetch({
      quota: defaultQuotaResponse,
      balance: () => balanceResponse([starterBucket()]),
    });
    const lines = captureConsole();

    await startZcodeBalancePolling();

    expect(spy).toHaveBeenCalledTimes(1);
    expect(calls[0].url).toBe(QUOTA_URL);
    expect(calls[0].headers.get("authorization")).toBe(`Bearer ${CREDENTIAL.apiKey}`);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(new RegExp(`5H 100% until 12:00, 7D quota 93% until ${asPattern(WEEK_RESET_TEXT)}$`));
  });

  it("polls the starter balance with only a linked app and no api key", async () => {
    vi.stubEnv("ZCODE_API_KEY", "");
    vi.stubEnv("ZCODE_CREDENTIAL_SECRET", "fixed-secret");
    state.files = {
      [CREDENTIALS_PATH]: JSON.stringify({
        zcodejwttoken: encryptFixture(CREDENTIAL.jwt, "fixed-secret"),
      }),
      [TELEMETRY_PATH]: JSON.stringify({ deviceMid: CREDENTIAL.deviceMid }),
    };
    const { spy, calls } = mockFetch({
      quota: defaultQuotaResponse,
      balance: () => balanceResponse([starterBucket()]),
    });
    const lines = captureConsole();

    await startZcodeBalancePolling();

    expect(spy).toHaveBeenCalledTimes(1);
    expect(calls[0].url.startsWith(BALANCE_URL_PREFIX)).toBe(true);
    expect(calls[0].headers.get("authorization")).toBe(`Bearer ${CREDENTIAL.jwt}`);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^\[zcode\] \[\d{2}:\d{2}:\d{2}\] starter 100%$/);
  });
});

describe("decryptZcodeCredential", () => {
  it("round-trips an app-format credential with a fixed secret", () => {
    const value = encryptFixture("jwt-payload-123", "fixed-secret");
    expect(decryptZcodeCredential(value, "fixed-secret")).toBe("jwt-payload-123");
  });

  it("throws on malformed input and on tampered ciphertext", () => {
    const value = encryptFixture("jwt-payload-123", "fixed-secret");
    expect(() => decryptZcodeCredential("not-an-enc-v1-value", "fixed-secret")).toThrow(/enc:v1/);
    const [iv, tag, cipher] = value.split(".");
    const tampered = `${iv}.${(tag[0] === "A" ? "B" : "A") + tag.slice(1)}.${cipher}`;
    expect(() => decryptZcodeCredential(tampered, "fixed-secret")).toThrow(/decryption failed/);
  });
});
