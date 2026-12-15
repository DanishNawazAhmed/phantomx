/**
 * Module D: thin wrapper around @google/genai (v1.x+ API).
 *
 * The rest of Module D only sees { model, generate() }, so tests inject a mock
 * and never reach the real API. No tools / function calling are configured.
 * The API key is passed in by the caller (from getEnv()) and never logged.
 */
import { GoogleGenAI } from '@google/genai';

/**
 * @param {{ apiKey: string, model: string }} options
 * @returns {{ model: string, generate: (req: { systemInstruction: string, contents: string, responseSchema: object, signal?: AbortSignal }) => Promise<string> }}
 */
export function createGeminiClient({ apiKey, model }) {
  if (!apiKey) throw new Error('createGeminiClient: apiKey is required');
  const ai = new GoogleGenAI({ apiKey });
  return {
    model,
    async generate({ systemInstruction, contents, responseSchema, signal }) {
      const response = await ai.models.generateContent({
        model,
        contents,
        config: {
          systemInstruction,
          responseMimeType: 'application/json',
          responseSchema,
          temperature: 0.2,
          candidateCount: 1,
          abortSignal: signal
        }
      });
      // `text` is a getter on GenerateContentResponse (undefined when blocked or empty).
      return typeof response?.text === 'string' ? response.text : '';
    }
  };
}

export default createGeminiClient;
