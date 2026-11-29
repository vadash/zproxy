/**
 * ZCode gateway diagnostics: the machinery to reach for when the desktop app
 * or the gateway changes under the signing proxy.
 *
 *   npm run zcode:debug                 — bundle contract + unsigned probes of
 *                                         the known gateway bases
 *   npm run zcode:debug -- --signed     — same, but signs (gate + handshake +
 *                                         request signature) and reports the rung
 *                                         the ladder stopped at
 *   npm run zcode:debug -- --non-stream — send `stream:false` explicitly, the
 *                                         call the buffered route makes
 *   npm run zcode:debug -- <base> [...] — probe these bases instead
 *
 * The credential comes from ZCODE_API_KEY and is never printed. Each probe
 * POSTs a minimal /v1/messages and prints status, the signing outcome and the
 * body head, which is what tells you: is the path reachable, does it enforce
 * the signature, which rung of the ladder failed.
 */

import { applyZcodeHeaders, ZCODE_APP_VERSION, zcodeIdentityHeaders } from "../src/zcode-headers";
import { applyZcodeSigning, parseZcodeCredential } from "../src/zcode-signing";
import { checkZcodeContract, resolveZcodeBundlePath } from "../src/zcode-contract";

/** Known gateway bases: the 4.0 anthropic base, then the legacy ones. */
const KNOWN_BASES = [
  "https://zcode.z.ai/api/v1/ultra/anthropic",
  "https://zcode.z.ai/api/v1/zcode-plan/anthropic",
  "https://zcode.z.ai/api/v1/ultra-zai/anthropic",
];

const PROBE_PATH = "/v1/messages";
/** Probe payload; `--non-stream` pins the field the buffered route sends. */
function probeBody(nonStream: boolean): string {
  return JSON.stringify({
    model: "glm-4.7",
    max_tokens: 8,
    ...(nonStream ? { stream: false } : {}),
    messages: [{ role: "user", content: "say ok" }],
  });
}
const BODY_HEAD_CHARS = 200;

function line(message: string): void {
  console.log(message);
}

function reportContract(): void {
  const bundlePath = resolveZcodeBundlePath();
  line(`bundle: ${bundlePath}`);
  line(`app version: ${ZCODE_APP_VERSION}`);
  const check = checkZcodeContract(bundlePath);
  if (check.skipped) {
    line("contract: skipped (bundle not found or unreadable)");
    return;
  }
  line(
    check.missing.length === 0
      ? "contract: all pinned constants present"
      : `contract: ${check.missing.length} pinned constant(s) missing — ${check.missing
          .map((c) => `"${c.value}" (${c.purpose})`)
          .join(", ")}`,
  );
}

function bodyHead(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > BODY_HEAD_CHARS ? `${flat.slice(0, BODY_HEAD_CHARS)}…` : flat;
}

async function probe(base: string, credential: string, signed: boolean, nonStream: boolean): Promise<void> {
  const headers = zcodeIdentityHeaders(credential);
  headers.set("content-type", "application/json");
  let outcome = "unsigned: probes run without the signing ladder";
  if (signed) {
    const parsed = parseZcodeCredential(credential);
    if (parsed === null) {
      line(`${base} -> unusable credential (needs <id>.<secret> or a project-access token)`);
      return;
    }
    const result = await applyZcodeSigning(headers, parsed, {
      now: Date.now(),
      clientVersion: ZCODE_APP_VERSION,
    });
    outcome = result.signed ? "signed" : `unsigned: ${result.reason}`;
  }
  try {
    const response = await fetch(`${base}${PROBE_PATH}`, {
      method: "POST",
      headers,
      body: probeBody(nonStream),
    });
    const text = await response.text();
    line(`${base} -> ${response.status} (${outcome}) ${bodyHead(text)}`);
  } catch (err) {
    line(`${base} -> transport failure (${outcome}) ${String(err)}`);
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2).filter((arg: string) => arg !== "--");
  const signed = args.includes("--signed");
  const nonStream = args.includes("--non-stream");
  const bases = args.filter((arg: string) => arg !== "--signed" && arg !== "--non-stream");
  const targets = (bases.length > 0 ? bases : [process.env.ZCODE_GATEWAY_BASE, ...KNOWN_BASES]).filter(
    (base: string | undefined): base is string => Boolean(base),
  );
  const credential = (process.env.ZCODE_API_KEY ?? "").trim();

  reportContract();
  line(
    `proxy gateway base (ZCODE_GATEWAY_BASE): ${process.env.ZCODE_GATEWAY_BASE ?? "<unset: entry point default>"}`,
  );
  if (!credential) {
    line("probe: skipped — set ZCODE_API_KEY to probe the gateway bases");
    return;
  }
  line(
    `probe: ${signed ? "signed" : "unsigned"} POST ${PROBE_PATH} (${nonStream ? "stream:false" : "no stream field"}) on ${targets.length} base(s)`,
  );
  for (const base of targets) {
    if (base) await probe(base, credential, signed, nonStream);
  }
}

void main();

