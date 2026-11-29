import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { detectProvider } from "./llm.js";

describe("detectProvider — Anthropic model selection", () => {
  const originalAnthropicKey = process.env.ANTHROPIC_API_KEY;
  const originalOpenAiKey = process.env.OPENAI_API_KEY;
  const originalModel = process.env.AISOC_LLM_MODEL;

  beforeEach(() => {
    delete process.env.ANTHROPIC_API_KEY;
    delete process.env.OPENAI_API_KEY;
    delete process.env.AISOC_LLM_MODEL;
  });

  afterEach(() => {
    if (originalAnthropicKey === undefined) delete process.env.ANTHROPIC_API_KEY;
    else process.env.ANTHROPIC_API_KEY = originalAnthropicKey;
    if (originalOpenAiKey === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = originalOpenAiKey;
    if (originalModel === undefined) delete process.env.AISOC_LLM_MODEL;
    else process.env.AISOC_LLM_MODEL = originalModel;
  });

  it("uses the current Anthropic default", () => {
    process.env.ANTHROPIC_API_KEY = "test-key";

    expect(detectProvider()).toEqual({ name: "anthropic", model: "claude-haiku-4-5-20251001" });
  });

  it("honours AISOC_LLM_MODEL", () => {
    process.env.ANTHROPIC_API_KEY = "test-key";
    process.env.AISOC_LLM_MODEL = "tenant-model";

    expect(detectProvider()).toEqual({ name: "anthropic", model: "tenant-model" });
  });
});
