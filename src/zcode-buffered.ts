/**
 * Buffered route for the local ZCode proxy.
 *
 * The harness only speaks SSE. The gateway is unstable mid-stream: when it
 * drops the socket, the proxy has already sent SSE bytes, so the harness
 * raises a connection error and the turn is lost with no partial result.
 *
 * The buffered route turns that into one atomic reply: the inbound
 * `stream:true` body is rewritten to `stream:false`, the gateway's whole
 * message JSON is buffered, and only then is it replayed as the SSE script
 * the Anthropic wire format defines. A failure therefore never leaves a
 * half-delivered message.
 *
 * Nothing here is protocol guesswork: the harness parser requires
 * `message_start` before any content, seeds `text` blocks empty (so text must
 * arrive as a `text_delta`), seeds `thinking` from the start block but takes
 * the signature only as a `signature_delta`, and finalizes a `tool_use` from
 * the accumulated `input_json_delta` payload.
 */

import { mapClaudeModel } from "./zcode-model";

/** First path segment selecting the buffered route; the bare route keeps streaming. */
export const BUFFERED_SLUG = "buffered";

/** Keepalive frame: the harness surfaces `ping` as liveness, other names are ignored. */
export const PING_FRAME = 'event: ping\ndata: {"type":"ping"}\n\n';

export interface BufferedRoute {
  /** True when the request asked for the buffered route. */
  buffered: boolean;
  /** Path to forward upstream, with the slug segment removed. */
  upstreamPath: string;
}

/** Splits `/buffered/...` off a request path; only a whole segment matches. */
export function splitBufferedSlug(pathname: string): BufferedRoute {
  const prefix = `/${BUFFERED_SLUG}`;
  if (pathname === prefix) return { buffered: true, upstreamPath: "/" };
  if (!pathname.startsWith(`${prefix}/`)) return { buffered: false, upstreamPath: pathname };
  return { buffered: true, upstreamPath: pathname.slice(prefix.length) };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** TextEncoder output is typed against ArrayBufferLike; fetch wants ArrayBuffer-backed bytes. */
function encode(text: string): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(text) as Uint8Array<ArrayBuffer>;
}

export interface BufferedRewrite {
  /** Body to send upstream: the same JSON with `stream` forced to false. */
  body: Uint8Array<ArrayBuffer>;
  /** True when the caller asked for SSE, so the reply must be replayed as SSE. */
  sse: boolean;
  /** Claude-to-GLM model rewrite applied to the body, or null when none was. */
  model: { from: string; to: string } | null;
  /** Image blocks in the request, so the reply can be checked for having seen them. */
  images: number;
}

function countImageBlocks(value: unknown): number {
  if (Array.isArray(value)) {
    let total = 0;
    for (const entry of value) total += countImageBlocks(entry);
    return total;
  }
  if (!isRecord(value)) return 0;
  let total = value.type === "image" || value.type === "image_url" ? 1 : 0;
  for (const key in value) total += countImageBlocks(value[key]);
  return total;
}

/**
 * Rewrites an inbound `/v1/messages` body to `stream:false` and maps a Claude
 * model name to its GLM target. Returns null for a body that is not a JSON
 * object: the buffered route cannot honour a shape it does not understand,
 * and a wrong rewrite is worse than a refusal.
 */
export function rewriteBufferedBody(body: Uint8Array): BufferedRewrite | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(body));
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;
  const sse = parsed.stream === true;
  parsed.stream = false;
  const from = parsed.model;
  const to = mapClaudeModel(from);
  if (to !== null) parsed.model = to;
  return {
    body: encode(JSON.stringify(parsed)),
    sse,
    model: to === null ? null : { from: from as string, to },
    images: countImageBlocks(parsed),
  };
}

export interface BufferedBlock {
  type: string;
  [key: string]: unknown;
}

/** The gateway's non-stream reply, narrowed to what the SSE replay uses. */
export interface BufferedMessage {
  id: string;
  model: string | null;
  content: BufferedBlock[];
  stopReason: string | null;
  stopSequence: string | null;
  usage: Record<string, unknown>;
}

/**
 * Reads a non-stream `/v1/messages` reply. Null when the body is not a
 * message envelope; the caller then reports an upstream failure instead of
 * replaying a shape the harness would misparse.
 */
export function parseBufferedMessage(body: Uint8Array): BufferedMessage | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(body));
  } catch {
    return null;
  }
  if (!isRecord(parsed) || parsed.type !== "message" || typeof parsed.id !== "string") return null;
  if (!Array.isArray(parsed.content)) return null;
  return {
    id: parsed.id,
    model: typeof parsed.model === "string" ? parsed.model : null,
    content: parsed.content.filter(
      (block): block is BufferedBlock => isRecord(block) && typeof block.type === "string",
    ),
    stopReason: typeof parsed.stop_reason === "string" ? parsed.stop_reason : null,
    stopSequence: typeof parsed.stop_sequence === "string" ? parsed.stop_sequence : null,
    usage: isRecord(parsed.usage) ? parsed.usage : {},
  };
}

/**
 * Why a reply to an image-carrying turn cannot be replayed, or null when it
 * may. The gateway sometimes drops the image blocks and answers from the text
 * alone; that reply bills far fewer input tokens than the images alone cost.
 * Only the token floor can show the loss, so treat any reply below it as a
 * failed turn instead of replaying an answer that never saw the images.
 */
export function imageDropMessage(
  imageCount: number,
  usage: Record<string, unknown>,
): string | null {
  if (imageCount <= 0) return null;
  const billed = typeof usage.input_tokens === "number" ? usage.input_tokens : 0;
  if (billed >= 1000 * imageCount) return null;
  return `gateway reply billed ${billed} input tokens for ${imageCount} image${
    imageCount === 1 ? "" : "s"
  }, so it cannot have seen them`;
}

function frame(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/** The type and message of a gateway error body, for an in-band replay. */
export function parseErrorEnvelope(body: Uint8Array): { type: string; message: string } | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(body));
  } catch {
    return null;
  }
  if (!isRecord(parsed) || !isRecord(parsed.error)) return null;
  const type = typeof parsed.error.type === "string" ? parsed.error.type : "api_error";
  const message = typeof parsed.error.message === "string" ? parsed.error.message : "gateway error";
  return { type, message };
}

/** An in-stream failure for a reply whose SSE headers already went out. */
export function sseErrorFrame(errorType: string, message: string): string {
  return frame("error", { type: "error", error: { type: errorType, message } });
}

/**
 * Replays a complete message as the SSE sequence for the same turn:
 * `message_start`, one start/delta/stop group per content block, a
 * `message_delta` carrying the terminal stop reason and output count, then
 * `message_stop`.
 */
export function synthesizeSse(message: BufferedMessage): string {
  const frames: string[] = [
    frame("message_start", {
      type: "message_start",
      message: {
        id: message.id,
        type: "message",
        role: "assistant",
        model: message.model,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        // Output tokens are only final in message_delta, as on the real stream.
        usage: { ...message.usage, output_tokens: 0 },
      },
    }),
  ];

  message.content.forEach((block, index) => {
    if (block.type === "text") {
      // The parser seeds a text block empty and takes the text from deltas.
      frames.push(frame("content_block_start", {
        type: "content_block_start",
        index,
        content_block: { type: "text", text: "" },
      }));
      const text = typeof block.text === "string" ? block.text : "";
      if (text) {
        frames.push(frame("content_block_delta", {
          type: "content_block_delta",
          index,
          delta: { type: "text_delta", text },
        }));
      }
    } else if (block.type === "thinking") {
      // Thinking is seeded from the start block, but its signature only
      // arrives as a delta.
      frames.push(frame("content_block_start", {
        type: "content_block_start",
        index,
        content_block: { type: "thinking", thinking: typeof block.thinking === "string" ? block.thinking : "" },
      }));
      if (typeof block.signature === "string" && block.signature) {
        frames.push(frame("content_block_delta", {
          type: "content_block_delta",
          index,
          delta: { type: "signature_delta", signature: block.signature },
        }));
      }
    } else if (block.type === "tool_use") {
      // The parser seeds tool arguments from `input` but finalizes from the
      // accumulated partial JSON, so send the payload as the delta the
      // official client also expects.
      frames.push(frame("content_block_start", {
        type: "content_block_start",
        index,
        content_block: { type: "tool_use", id: block.id, name: block.name, input: {} },
      }));
      frames.push(frame("content_block_delta", {
        type: "content_block_delta",
        index,
        delta: { type: "input_json_delta", partial_json: JSON.stringify(isRecord(block.input) ? block.input : {}) },
      }));
    } else {
      // redacted_thinking and server tools carry their whole payload in start.
      frames.push(frame("content_block_start", { type: "content_block_start", index, content_block: block }));
    }
    frames.push(frame("content_block_stop", { type: "content_block_stop", index }));
  });

  frames.push(frame("message_delta", {
    type: "message_delta",
    delta: { stop_reason: message.stopReason, stop_sequence: message.stopSequence },
    usage: { output_tokens: typeof message.usage.output_tokens === "number" ? message.usage.output_tokens : 0 },
  }));
  frames.push(frame("message_stop", { type: "message_stop" }));
  return frames.join("");
}
