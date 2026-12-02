import { describe, it, expect } from "vitest";
import {
  PING_FRAME,
  imageDropMessage,
  parseBufferedMessage,
  rewriteBufferedBody,
  splitBufferedSlug,
  sseErrorFrame,
  synthesizeSse,
} from "../../src/zcode-buffered";

function encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

interface DecodedFrame {
  event: string;
  data: Record<string, unknown>;
}

function decodeFrames(sse: string): DecodedFrame[] {
  return sse
    .split("\n\n")
    .filter((frame) => frame.length > 0)
    .map((frame) => {
      const [eventLine, dataLine] = frame.split("\n");
      return {
        event: eventLine.slice("event: ".length),
        data: JSON.parse(dataLine.slice("data: ".length)) as Record<string, unknown>,
      };
    });
}

describe("splitBufferedSlug", () => {
  it("strips only a whole first segment", () => {
    expect(splitBufferedSlug("/buffered/v1/messages")).toEqual({
      buffered: true,
      upstreamPath: "/v1/messages",
    });
    expect(splitBufferedSlug("/buffered")).toEqual({ buffered: true, upstreamPath: "/" });
    expect(splitBufferedSlug("/v1/messages")).toEqual({
      buffered: false,
      upstreamPath: "/v1/messages",
    });
    // A path that merely starts with the same letters is not the slug.
    expect(splitBufferedSlug("/bufferedx/v1/messages")).toEqual({
      buffered: false,
      upstreamPath: "/bufferedx/v1/messages",
    });
  });
});

describe("rewriteBufferedBody", () => {
  it("forces stream off and reports whether the caller asked for SSE", () => {
    const sse = rewriteBufferedBody(encode('{"model":"glm-4.7","stream":true,"messages":[]}'));
    expect(sse).not.toBeNull();
    expect(sse?.sse).toBe(true);
    expect(JSON.parse(new TextDecoder().decode(sse?.body))).toEqual({
      model: "glm-4.7",
      stream: false,
      messages: [],
    });

    const plain = rewriteBufferedBody(encode('{"model":"glm-4.7","messages":[]}'));
    expect(plain?.sse).toBe(false);
    expect(JSON.parse(new TextDecoder().decode(plain?.body))).toMatchObject({ stream: false });
  });

  it("maps a Claude model to its GLM target and still forces stream off", () => {
    const rewrite = rewriteBufferedBody(
      encode('{"model":"claude-opus-4-1","stream":true,"messages":[]}'),
    );
    expect(rewrite?.sse).toBe(true);
    expect(rewrite?.model).toEqual({ from: "claude-opus-4-1", to: "glm-5.4" });
    expect(JSON.parse(new TextDecoder().decode(rewrite?.body))).toEqual({
      model: "glm-5.4",
      stream: false,
      messages: [],
    });

    // A non-Claude model is reported as untouched.
    const plain = rewriteBufferedBody(encode('{"model":"glm-4.7","stream":true}'));
    expect(plain?.model).toBeNull();
  });

  it("counts inbound image blocks in both provider shapes", () => {
    const anthropic = rewriteBufferedBody(
      encode(
        JSON.stringify({
          messages: [
            {
              role: "user",
              content: [
                { type: "text", text: "what is this" },
                {
                  type: "image",
                  source: { type: "base64", media_type: "image/png", data: "aaaa" },
                },
              ],
            },
          ],
        }),
      ),
    );
    expect(anthropic?.images).toBe(1);

    const openai = rewriteBufferedBody(
      encode(
        JSON.stringify({
          messages: [
            {
              role: "user",
              content: [
                { type: "text", text: "and this" },
                { type: "image_url", image_url: { url: "https://example.test/a.png" } },
              ],
            },
          ],
        }),
      ),
    );
    expect(openai?.images).toBe(1);
  });

  it("counts every image block and reports zero for an imageless turn", () => {
    const mixed = rewriteBufferedBody(
      encode(
        JSON.stringify({
          messages: [
            {
              role: "user",
              content: [
                { type: "image", source: { type: "base64", data: "a" } },
                { type: "image", source: { type: "base64", data: "b" } },
              ],
            },
            {
              role: "user",
              content: [{ type: "image_url", image_url: { url: "https://example.test/c.png" } }],
            },
          ],
        }),
      ),
    );
    expect(mixed?.images).toBe(3);

    const plain = rewriteBufferedBody(
      encode('{"model":"glm-4.7","messages":[{"role":"user","content":"hi"}]}'),
    );
    expect(plain?.images).toBe(0);
  });

  it("refuses a body it cannot rewrite", () => {
    expect(rewriteBufferedBody(encode("not json"))).toBeNull();
    expect(rewriteBufferedBody(encode("[]"))).toBeNull();
    expect(rewriteBufferedBody(encode('"text"'))).toBeNull();
  });
});

describe("imageDropMessage", () => {
  it("fails a reply billed below the per-image token floor", () => {
    expect(imageDropMessage(3, { input_tokens: 45 })).toBe(
      "gateway reply billed 45 input tokens for 3 images, so it cannot have seen them",
    );
  });

  it("replays a reply billed at or above the floor", () => {
    expect(imageDropMessage(3, { input_tokens: 7341 })).toBeNull();
    expect(imageDropMessage(1, { input_tokens: 1000 })).toBeNull();
  });

  it("never trips an imageless turn", () => {
    expect(imageDropMessage(0, { input_tokens: 45 })).toBeNull();
  });
});

describe("parseBufferedMessage", () => {
  it("reads the message envelope and rejects anything else", () => {
    const parsed = parseBufferedMessage(
      encode(
        JSON.stringify({
          id: "msg_1",
          type: "message",
          model: "glm-4.7",
          content: [{ type: "text", text: "ok" }, { nonsense: true }],
          stop_reason: "end_turn",
          stop_sequence: null,
          usage: { input_tokens: 3, output_tokens: 4 },
        }),
      ),
    );
    expect(parsed).toEqual({
      id: "msg_1",
      model: "glm-4.7",
      content: [{ type: "text", text: "ok" }],
      stopReason: "end_turn",
      stopSequence: null,
      usage: { input_tokens: 3, output_tokens: 4 },
    });

    expect(parseBufferedMessage(encode('{"type":"error","error":{}}'))).toBeNull();
    expect(parseBufferedMessage(encode('{"type":"message","content":[]}'))).toBeNull();
    expect(parseBufferedMessage(encode("not json"))).toBeNull();
  });
});

describe("synthesizeSse", () => {
  it("replays every block type in order, then the terminal envelope", () => {
    const message = {
      id: "msg_2",
      model: "glm-4.7",
      content: [
        { type: "thinking", thinking: "weigh it", signature: "sig-abc" },
        { type: "text", text: "ok" },
        { type: "tool_use", id: "toolu_1", name: "read", input: { path: "a.ts" } },
      ],
      stopReason: "tool_use",
      stopSequence: null,
      usage: { input_tokens: 11, output_tokens: 22 },
    };
    const events = decodeFrames(synthesizeSse(message));

    expect(events.map((frame) => frame.event)).toEqual([
      "message_start",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "content_block_start",
      "content_block_delta",
      "content_block_stop",
      "message_delta",
      "message_stop",
    ]);

    // Message envelope: nothing pre-delivered, output tokens only in the delta.
    expect(events[0].data).toEqual({
      type: "message_start",
      message: {
        id: "msg_2",
        type: "message",
        role: "assistant",
        model: "glm-4.7",
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: 11, output_tokens: 0 },
      },
    });
    // Thinking: seeded whole at start, signature only as a delta.
    expect(events[1].data).toEqual({
      type: "content_block_start",
      index: 0,
      content_block: { type: "thinking", thinking: "weigh it" },
    });
    expect(events[2].data).toEqual({
      type: "content_block_delta",
      index: 0,
      delta: { type: "signature_delta", signature: "sig-abc" },
    });
    // Text: start empty, text in the delta.
    expect(events[4].data).toEqual({
      type: "content_block_start",
      index: 1,
      content_block: { type: "text", text: "" },
    });
    expect(events[5].data).toEqual({
      type: "content_block_delta",
      index: 1,
      delta: { type: "text_delta", text: "ok" },
    });
    // Tool call: id/name at start, arguments as one partial-JSON delta.
    expect(events[7].data).toEqual({
      type: "content_block_start",
      index: 2,
      content_block: { type: "tool_use", id: "toolu_1", name: "read", input: {} },
    });
    expect(events[8].data).toEqual({
      type: "content_block_delta",
      index: 2,
      delta: { type: "input_json_delta", partial_json: '{"path":"a.ts"}' },
    });
    expect(events[10].data).toEqual({
      type: "message_delta",
      delta: { stop_reason: "tool_use", stop_sequence: null },
      usage: { output_tokens: 22 },
    });
    expect(events[11].data).toEqual({ type: "message_stop" });
  });

  it("passes opaque blocks through whole", () => {
    const events = decodeFrames(
      synthesizeSse({
        id: "msg_3",
        model: null,
        content: [{ type: "redacted_thinking", data: "opaque" }],
        stopReason: null,
        stopSequence: null,
        usage: {},
      }),
    );
    expect(events[1].data).toEqual({
      type: "content_block_start",
      index: 0,
      content_block: { type: "redacted_thinking", data: "opaque" },
    });
    expect(events[3].data).toEqual({
      type: "message_delta",
      delta: { stop_reason: null, stop_sequence: null },
      usage: { output_tokens: 0 },
    });
  });
});

describe("stream frames", () => {
  it("names the keepalive ping and the in-band error", () => {
    expect(decodeFrames(PING_FRAME)).toEqual([{ event: "ping", data: { type: "ping" } }]);
    expect(decodeFrames(sseErrorFrame("api_error", "boom"))).toEqual([
      { event: "error", data: { type: "error", error: { type: "api_error", message: "boom" } } },
    ]);
  });
});
