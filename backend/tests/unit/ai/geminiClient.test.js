// geminiClient with @google/genai mocked: checks the request shape. No network.
import { describe, it, expect, vi, beforeEach } from 'vitest';

const generateContent = vi.fn();
const ctor = vi.fn();
vi.mock('@google/genai', async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    GoogleGenAI: vi.fn(function GoogleGenAI(opts) {
      ctor(opts);
      this.models = { generateContent };
    })
  };
});

const { createGeminiClient } = await import('../../../src/services/ai/geminiClient.js');
const { GEMINI_RESPONSE_SCHEMA } = await import('../../../src/services/ai/analysisSchema.js');

beforeEach(() => {
  generateContent.mockReset();
  ctor.mockReset();
});

describe('createGeminiClient', () => {
  it('requires an API key', () => {
    expect(() => createGeminiClient({ apiKey: '', model: 'm' })).toThrow(/apiKey/);
    expect(ctor).not.toHaveBeenCalled();
  });

  it('sends a JSON-mode request with schema, system instruction and abort signal, and no tools', async () => {
    generateContent.mockResolvedValue({ text: '{"ok":true}' });
    const client = createGeminiClient({ apiKey: 'test-key-not-real', model: 'gemini-test-model' });
    const signal = new AbortController().signal;
    const text = await client.generate({ systemInstruction: 'SYS', contents: 'USER', responseSchema: GEMINI_RESPONSE_SCHEMA, signal });

    expect(text).toBe('{"ok":true}');
    expect(client.model).toBe('gemini-test-model');
    expect(ctor).toHaveBeenCalledWith({ apiKey: 'test-key-not-real' });
    const req = generateContent.mock.calls[0][0];
    expect(req.model).toBe('gemini-test-model');
    expect(req.contents).toBe('USER');
    expect(req.config).toMatchObject({
      systemInstruction: 'SYS',
      responseMimeType: 'application/json',
      responseSchema: GEMINI_RESPONSE_SCHEMA,
      abortSignal: signal
    });
    expect(req.config).not.toHaveProperty('responseJsonSchema');
    expect(req.config).not.toHaveProperty('tools');
    expect(req.config).not.toHaveProperty('toolConfig');
    expect(req).not.toHaveProperty('tools');
  });

  it('returns an empty string when response.text is undefined (blocked / empty)', async () => {
    generateContent.mockResolvedValue({ text: undefined });
    const client = createGeminiClient({ apiKey: 'k', model: 'm' });
    expect(await client.generate({ systemInstruction: 's', contents: 'c' })).toBe('');
  });

  it('passes SDK errors through (analyzeEmail classifies them)', async () => {
    generateContent.mockRejectedValue(Object.assign(new Error('Too Many Requests'), { status: 429 }));
    const client = createGeminiClient({ apiKey: 'k', model: 'm' });
    await expect(client.generate({ systemInstruction: 's', contents: 'c' })).rejects.toMatchObject({ status: 429 });
  });
});
