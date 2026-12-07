/**
 * Atomic admission accounting shared by the providers.
 *
 * A grant lives from admission until the caller releases it. Acquisition is
 * synchronous, so the global and per-IP checks cannot interleave. Release is
 * idempotent: a response can settle and a socket close can both call it.
 */

import type http from "node:http";

export interface AdmissionConfig {
  /** Requests allowed at once, across every source. */
  global: number;
  /** Requests allowed at once from one source key. */
  perIp: number;
  /** Loopback sources skip the per-IP cap but still count toward the global cap. */
  exemptLoopbackPerIp?: boolean;
  /** Source key; defaults to the raw socket remote address. */
  key?: (req: http.IncomingMessage) => string;
  /** Normalizes the source key before counting; identity by default. */
  normalize?: (key: string) => string;
  /** Loopback test for the source key; the ZCode loopback test by default. */
  isLoopback?: (key: string) => boolean;
}

export type AdmissionDecision =
  | { allowed: true; release: () => void }
  | { allowed: false; reason: "global" | "per_ip" };

export interface AdmissionLimiter {
  acquire(req: http.IncomingMessage): AdmissionDecision;
}

export function isLoopbackAddress(address: string): boolean {
  if (address === "::1" || address.startsWith("127.")) return true;
  const mapped = /^::ffff:(.+)$/i.exec(address)?.[1];
  return mapped !== undefined && isLoopbackAddress(mapped);
}

export function createAdmissionLimiter(config: AdmissionConfig): AdmissionLimiter {
  let active = 0;
  const activeByKey = new Map<string, number>();
  const keyOf = config.key ?? ((req: http.IncomingMessage) => req.socket.remoteAddress ?? "unknown");
  const normalize = config.normalize ?? ((key: string) => key);
  const isLoopback = config.isLoopback ?? isLoopbackAddress;

  return {
    acquire(req: http.IncomingMessage): AdmissionDecision {
      const source = keyOf(req);
      const key = normalize(source);
      const enforcePerIp = !(config.exemptLoopbackPerIp === true && isLoopback(source));
      const current = enforcePerIp ? (activeByKey.get(key) ?? 0) : 0;
      if (active >= config.global) return { allowed: false, reason: "global" };
      if (enforcePerIp && current >= config.perIp) return { allowed: false, reason: "per_ip" };

      active += 1;
      if (enforcePerIp) activeByKey.set(key, current + 1);
      let released = false;
      return {
        allowed: true,
        release(): void {
          if (released) return;
          released = true;
          active -= 1;
          if (!enforcePerIp) return;
          const remaining = (activeByKey.get(key) ?? 1) - 1;
          if (remaining === 0) activeByKey.delete(key);
          else activeByKey.set(key, remaining);
        },
      };
    },
  };
}
