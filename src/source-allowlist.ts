/**
 * Source-address allowlist shared by the gateway providers.
 *
 * The check runs before authentication and before any body read. Only the
 * TCP peer address counts: forwarded headers are attacker-controlled and
 * must never widen the allowlist.
 */

import net from "node:net";

/** Default private, loopback, and link-local ranges. */
export const DEFAULT_ALLOWED_CIDRS = [
  "127.0.0.0/8",
  "::1/128",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "fe80::/10",
  "fc00::/7",
  "100.64.0.0/10",
] as const;

export interface SourceAllowList {
  readonly cidrs: readonly string[];
  allows(address: string | null | undefined): boolean;
}

const MAPPED_DOTTED = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i;
const MAPPED_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i;

/** An IPv4-mapped IPv6 address becomes its IPv4 form; other values pass through. */
export function normalizeSourceAddress(address: string): string {
  const bare = address.trim().replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  const dotted = MAPPED_DOTTED.exec(bare);
  if (dotted !== null) return dotted[1];
  const hex = MAPPED_HEX.exec(bare);
  if (hex !== null) {
    const high = Number.parseInt(hex[1], 16);
    const low = Number.parseInt(hex[2], 16);
    return [high >> 8, high & 0xff, low >> 8, low & 0xff].join(".");
  }
  return bare;
}

function familyOf(address: string): "ipv4" | "ipv6" {
  return address.includes(":") ? "ipv6" : "ipv4";
}

function parseCidr(entry: string): { network: string; prefix: number } {
  const slash = entry.indexOf("/");
  const network = slash === -1 ? entry : entry.slice(0, slash);
  const kind = net.isIP(network);
  if (kind === 0) throw new Error(`invalid allowlist address: ${entry}`);
  const prefix = slash === -1 ? (kind === 4 ? 32 : 128) : Number(entry.slice(slash + 1));
  const max = kind === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) {
    throw new Error(`invalid allowlist prefix: ${entry}`);
  }
  return { network, prefix };
}

export function createSourceAllowList(raw?: string): SourceAllowList {
  const entries =
    raw === undefined || raw.trim() === ""
      ? [...DEFAULT_ALLOWED_CIDRS]
      : raw
          .split(",")
          .map((entry) => entry.trim())
          .filter((entry) => entry !== "");

  const block = new net.BlockList();
  for (const entry of entries) {
    const { network, prefix } = parseCidr(entry);
    block.addSubnet(network, prefix, familyOf(network));
  }

  return {
    cidrs: entries,
    allows(address: string | null | undefined): boolean {
      if (address === null || address === undefined || address.trim() === "") return false;
      const normalized = normalizeSourceAddress(address);
      try {
        return block.check(normalized, familyOf(normalized));
      } catch {
        return false;
      }
    },
  };
}
