import { describe, it, expect } from "vitest";
import {
  ZCODE_MODEL_FLASH,
  ZCODE_MODEL_OPUS,
  mapClaudeModel,
  rewriteRequestBodyModel,
} from "../../src/zcode-model";

function encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

describe("mapClaudeModel", () => {
  it("routes each Claude family to its matching GLM tier", () => {
    expect(mapClaudeModel("claude-opus-5")).toBe("glm-5.4");
    expect(mapClaudeModel("claude-opus-4-5-20251101")).toBe("glm-5.4");
    expect(mapClaudeModel("claude-sonnet-5")).toBe("glm-5.3");
    expect(mapClaudeModel("claude-sonnet-4-5-20250929")).toBe("glm-5.3");
    expect(mapClaudeModel("claude-haiku-5")).toBe("glm-5.3-flash");
    expect(mapClaudeModel("claude-haiku-4-5-20251001")).toBe("glm-5.3-flash");
    expect(mapClaudeModel("claude-fable-5")).toBe("glm-5.3-flash");
    // Dated/deprecated Claude names are still Claude names.
    expect(mapClaudeModel("claude-opus-4-0 (deprecated)")).toBe("glm-5.4");
  });

  it("leaves non-Claude and non-string models alone", () => {
    expect(mapClaudeModel("glm-4.7")).toBeNull();
    expect(mapClaudeModel("glm-5.3")).toBeNull();
    expect(mapClaudeModel("glm-5.3-flash")).toBeNull();
    expect(mapClaudeModel("glm-5.4")).toBeNull();
    expect(mapClaudeModel("not-claude-sonnet")).toBeNull();
    expect(mapClaudeModel("")).toBeNull();
    expect(mapClaudeModel(undefined)).toBeNull();
    expect(mapClaudeModel(42)).toBeNull();
  });

  it("uses the exact upstream model identifiers", () => {
    expect(ZCODE_MODEL_OPUS).toBe("glm-5.4");
    expect(ZCODE_MODEL_FLASH).toBe("glm-5.3-flash");
  });
});

describe("rewriteRequestBodyModel", () => {
  it("rewrites only the model field", () => {
    const rewrite = rewriteRequestBodyModel(
      encode('{"model":"claude-sonnet-4-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}'),
    );
    expect(rewrite?.from).toBe("claude-sonnet-4-5");
    expect(rewrite?.to).toBe("glm-5.3");
    expect(JSON.parse(new TextDecoder().decode(rewrite?.body))).toEqual({
      model: "glm-5.3",
      max_tokens: 10,
      messages: [{ role: "user", content: "hi" }],
    });
  });

  it("reports nothing to rewrite for a non-Claude or unusable body", () => {
    expect(rewriteRequestBodyModel(encode('{"model":"glm-4.7"}'))).toBeNull();
    expect(rewriteRequestBodyModel(encode('{"messages":[]}'))).toBeNull();
    expect(rewriteRequestBodyModel(encode("not json"))).toBeNull();
    expect(rewriteRequestBodyModel(encode("[]"))).toBeNull();
  });
});
