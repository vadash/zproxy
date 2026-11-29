/**
 * Model rewrite for the local ZCode proxy only.
 *
 * A harness pointed at `npm run zcode` sends Anthropic model names
 * (`claude-sonnet-4-5`, `claude-opus-4-1`, ...). The gateway serves GLM
 * models, so `/v1/messages` bodies are rewritten before they go upstream:
 * haiku-class names use GLM-5.3-Flash, sonnet-class names use GLM-5.3,
 * and opus-class names use GLM-5.4. Other Claude names use the flash tier.
 * The workers never rewrite model names.
 */

/** GLM target for an opus-class Claude name. */
export const ZCODE_MODEL_OPUS = "glm-5.4";

/** GLM target for a sonnet-class Claude name. */
export const ZCODE_MODEL_SONNET = "glm-5.3";

/** GLM target for a haiku-class or any unrecognized Claude name. */
export const ZCODE_MODEL_FLASH = "glm-5.3-flash";

/**
 * Maps a Claude model name to its GLM target, or null when the name is not a
 * Claude one (already-GLM names and anything else pass through untouched).
 */
export function mapClaudeModel(model: unknown): string | null {
  if (typeof model !== "string") return null;
  const name = model.trim().toLowerCase();
  if (!name.startsWith("claude-")) return null;
  if (name.includes("haiku")) return ZCODE_MODEL_FLASH;
  if (name.includes("sonnet")) return ZCODE_MODEL_SONNET;
  if (name.includes("opus")) return ZCODE_MODEL_OPUS;
  return ZCODE_MODEL_FLASH;
}

/** A body with its `model` field rewritten, plus both names for the log. */
export interface ModelRewrite {
  body: Uint8Array<ArrayBuffer>;
  from: string;
  to: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Rewrites the `model` field of a JSON request body. Null when the body is
 * not a JSON object, carries no model, or the model is not a Claude name -
 * the caller then forwards the original bytes untouched, so a non-Claude
 * request keeps its exact encoding.
 */
export function rewriteRequestBodyModel(body: Uint8Array): ModelRewrite | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(body));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const record = parsed as Record<string, unknown>;
  const from = record.model;
  const to = mapClaudeModel(from);
  if (to === null) return null;
  record.model = to;
  return {
    body: textEncoder.encode(JSON.stringify(record)) as Uint8Array<ArrayBuffer>,
    from: from as string,
    to,
  };
}
