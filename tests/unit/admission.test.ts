import { describe, expect, it } from "vitest";
import type http from "node:http";
import {
  createAdmissionLimiter,
  type AdmissionDecision,
  type AdmissionLimiter,
} from "../../src/admission";

function request(
  remoteAddress: string,
  headers: Record<string, string> = {},
): http.IncomingMessage {
  return { socket: { remoteAddress }, headers } as unknown as http.IncomingMessage;
}

function grant(
  limiter: AdmissionLimiter,
  req: http.IncomingMessage,
): Extract<AdmissionDecision, { allowed: true }> {
  const decision = limiter.acquire(req);
  if (!decision.allowed) throw new Error(`expected admission, got ${decision.reason}`);
  return decision;
}

describe("admission limiter", () => {
  it("caps active acquisitions globally across source addresses", () => {
    const limiter = createAdmissionLimiter({ global: 2, perIp: 10 });
    grant(limiter, request("203.0.113.10"));
    grant(limiter, request("203.0.113.11"));

    expect(limiter.acquire(request("203.0.113.12"))).toEqual({
      allowed: false,
      reason: "global",
    });
  });

  it("caps active acquisitions per source address", () => {
    const limiter = createAdmissionLimiter({ global: 10, perIp: 2 });
    grant(limiter, request("203.0.113.10"));
    grant(limiter, request("203.0.113.10"));
    grant(limiter, request("203.0.113.11"));

    expect(limiter.acquire(request("203.0.113.10"))).toEqual({
      allowed: false,
      reason: "per_ip",
    });
  });

  it("exempts loopback from the per-IP cap but still counts it globally", () => {
    const limiter = createAdmissionLimiter({ global: 3, perIp: 1, exemptLoopbackPerIp: true });
    grant(limiter, request("127.0.0.1"));
    grant(limiter, request("127.0.0.1"));
    grant(limiter, request("::ffff:127.0.0.1"));

    expect(limiter.acquire(request("127.0.0.1"))).toEqual({
      allowed: false,
      reason: "global",
    });
  });

  it("applies the per-IP cap to loopback unless the config exempts it", () => {
    const limiter = createAdmissionLimiter({ global: 10, perIp: 1 });
    grant(limiter, request("127.0.0.1"));

    expect(limiter.acquire(request("127.0.0.1"))).toEqual({
      allowed: false,
      reason: "per_ip",
    });
  });

  it("releases idempotently so a double release cannot free a foreign slot", () => {
    const limiter = createAdmissionLimiter({ global: 2, perIp: 1 });
    const first = grant(limiter, request("203.0.113.10"));
    grant(limiter, request("203.0.113.11"));

    first.release();
    first.release();
    grant(limiter, request("203.0.113.12"));

    expect(limiter.acquire(request("203.0.113.13"))).toEqual({
      allowed: false,
      reason: "global",
    });
  });

  it("cleans up a source count after its last release", () => {
    const limiter = createAdmissionLimiter({ global: 10, perIp: 1 });
    const first = grant(limiter, request("203.0.113.10"));
    first.release();

    grant(limiter, request("203.0.113.10"));

    expect(limiter.acquire(request("203.0.113.10"))).toEqual({
      allowed: false,
      reason: "per_ip",
    });
  });

  it("uses the configured key function and normalization", () => {
    const limiter = createAdmissionLimiter({
      global: 10,
      perIp: 1,
      key: (req) => req.headers["x-client"] as string,
      normalize: (key) => key.toLowerCase(),
    });
    grant(limiter, request("203.0.113.10", { "x-client": "Laptop" }));

    expect(limiter.acquire(request("203.0.113.11", { "x-client": "laptop" }))).toEqual({
      allowed: false,
      reason: "per_ip",
    });
  });
});
