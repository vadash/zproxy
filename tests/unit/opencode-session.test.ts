import { describe, expect, it } from "vitest";
import {
  extractOpencodeSession,
  mapOpencodeSession,
  sessionLogLabel,
} from "../../src/opencode-session";

const UUID_A = "550e8400-e29b-41d4-a716-446655440000";
const UUID_B = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

describe("opencode session extraction", () => {
  it("prefers x-opencode-session over every other session header", () => {
    const result = extractOpencodeSession({
      "x-opencode-session": "explicit",
      "x-aaa-session": "other",
      "x-client-id": UUID_A,
    });

    expect(result).toEqual({
      ok: true,
      raw: "explicit",
      mapped: mapOpencodeSession("explicit"),
    });
  });

  it("uses the lexicographically first session-named header, case-insensitively", () => {
    const result = extractOpencodeSession({
      "X-Zebra-Session": "zebra",
      "x-alpha-session": "alpha",
      "x-middle-session": "middle",
    });

    expect(result.ok && result.raw).toBe("alpha");
  });

  it("falls back to exactly one non-excluded UUID-valued header", () => {
    const result = extractOpencodeSession({
      "x-client-id": UUID_A,
      "content-type": "application/json",
    });

    expect(result).toEqual({
      ok: true,
      raw: UUID_A,
      mapped: mapOpencodeSession(UUID_A),
    });
  });

  it("reports missing_session when no header qualifies", () => {
    const result = extractOpencodeSession({ "content-type": "application/json" });

    expect(result).toEqual({ ok: false, code: "missing_session" });
  });

  it("reports ambiguous_session for two UUID-valued headers", () => {
    const result = extractOpencodeSession({
      "x-client-id": UUID_A,
      "x-device-id": UUID_B,
    });

    expect(result).toEqual({ ok: false, code: "ambiguous_session" });
  });

  it("never counts excluded headers as session candidates", () => {
    const result = extractOpencodeSession({
      authorization: `Bearer ${UUID_A}`,
      "user-agent": UUID_B,
      "content-type": "application/json",
    });

    expect(result).toEqual({ ok: false, code: "missing_session" });
  });

  it("ignores a session-named header with an empty value", () => {
    const result = extractOpencodeSession({ "x-session": "  ", "x-client-id": UUID_A });

    expect(result.ok && result.raw).toBe(UUID_A);
  });
});

describe("opencode session mapping", () => {
  it("maps the worked example deterministically", () => {
    expect(mapOpencodeSession("abc")).toBe("ses_40a0493f95b628438acf1b9b");
  });

  it("is stable for the same raw id and differs for another", () => {
    expect(mapOpencodeSession(UUID_A)).toBe(mapOpencodeSession(UUID_A));
    expect(mapOpencodeSession(UUID_A)).not.toBe(mapOpencodeSession(UUID_B));
  });

  it("logs only a short mapped prefix", () => {
    const mapped = mapOpencodeSession("abc");

    expect(sessionLogLabel(mapped)).toBe("ses_40a0493f95b6");
    expect(sessionLogLabel(mapped)).not.toContain("abc");
  });
});
