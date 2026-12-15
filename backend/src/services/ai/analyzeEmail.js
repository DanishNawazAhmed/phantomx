/**
 * Module D: Gemini contextual analysis.
 *
 *   analyzeEmail({ parsed, auth, rules, iocs, threatIntel, mitreMappings, baseScore, consent }, deps?)
 *     -> Promise<AiAnalysis>   (never throws)
 *
 *   AiAnalysis = { status: 'completed'|'unavailable'|'unconfigured'|'skipped_no_consent',
 *                  reason?, model?, result?, unverifiedIocsDropped: [String], confidenceModifier: Number }
 *
 * Status / reason:
 *   consent !== true            skipped_no_consent / no_consent      (the client is never created or called)
 *   no GEMINI_API_KEY           unconfigured / missing_api_key
 *   no answer in timeoutMs      unavailable / timeout                 (request aborted)
 *   HTTP 429 / quota            unavailable / rate_limited
 *   other provider error        unavailable / provider_error
 *   empty / blocked response    unavailable / empty_response
 *   not JSON                    unavailable / invalid_json
 *   wrong shape                 unavailable / schema_mismatch
 *   bug in this module          unavailable / internal_error
 *
 * On 'completed': confidenceModifier is clamped to an integer in -10..10, result.mitreMappings is
 * filtered to the allowlist, and indicators not backed by extracted data are removed from the
 * text and listed in unverifiedIocsDropped. Any other status: modifier 0, no result.
 *
 * `deps` is for tests: { client, env, timeoutMs }. Production uses getEnv() and the real client.
 */
import { getEnv } from '../../config/env.js';
import { logger } from '../../utils/logger.js';
import { getTechnique } from '../../config/mitre.js';
import { createGeminiClient } from './geminiClient.js';
import { aiOutputSchema, clampModifier, GEMINI_RESPONSE_SCHEMA } from './analysisSchema.js';
import { buildPrompt } from './prompts.js';
import { verifyIocs } from './verifyIocs.js';

export const AI_TIMEOUT_MS = 15_000;
const MAX_RESPONSE_CHARS = 200_000;
const TIMED_OUT = Symbol('timed-out');

function notCompleted(status, reason, model) {
  return {
    status,
    reason,
    ...(model ? { model } : {}),
    unverifiedIocsDropped: [],
    confidenceModifier: 0
  };
}

/** Maps a provider error to a reason code. Never logs the message (it could echo request data). */
export function classifyError(err) {
  if (!err) return 'provider_error';
  if (err.name === 'AbortError' || err.name === 'TimeoutError') return 'timeout';
  const status = Number(err.status ?? err.code ?? err.response?.status);
  if (status === 429) return 'rate_limited';
  const message = typeof err.message === 'string' ? err.message.slice(0, 2000) : '';
  if (/\b429\b|RESOURCE_EXHAUSTED|rate.?limit|quota/i.test(message)) return 'rate_limited';
  return 'provider_error';
}

/** Strips a ```json fence if the model added one despite the JSON MIME type. */
function unfence(text) {
  const t = text.trim();
  const m = /^```(?:json)?\s*\n?([\s\S]*?)\n?```$/i.exec(t);
  return m ? m[1] : t;
}

/** Allowlisted, deduplicated techniques with a non-empty rationale; canonical IDs. */
function filterMappings(mappings) {
  const seen = new Set();
  const out = [];
  let removed = 0;
  for (const m of mappings ?? []) {
    const t = getTechnique(m?.techniqueId);
    if (!t || !m.rationale || seen.has(t.techniqueId)) {
      removed += 1;
      continue;
    }
    seen.add(t.techniqueId);
    out.push({ techniqueId: t.techniqueId, rationale: m.rationale });
  }
  return { mappings: out, removed };
}

async function callWithTimeout(client, request, timeoutMs) {
  const controller = new AbortController();
  let timer;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => {
      resolve(TIMED_OUT); // settle first so the race reports a timeout, then cancel the request
      controller.abort();
    }, timeoutMs);
    timer.unref?.();
  });
  try {
    return await Promise.race([
      Promise.resolve().then(() => client.generate({ ...request, signal: controller.signal })),
      deadline
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * @param {object} input see module header
 * @param {{ client?: { model?: string, generate: Function }, env?: object, timeoutMs?: number }} [deps]
 * @returns {Promise<object>} AiAnalysis
 */
export async function analyzeEmail(input = {}, deps = {}) {
  try {
    if (!input || input.consent !== true) return notCompleted('skipped_no_consent', 'no_consent');

    const env = deps.env ?? getEnv();
    const apiKey = env?.GEMINI_API_KEY;
    if (!apiKey) return notCompleted('unconfigured', 'missing_api_key');

    const client = deps.client ?? createGeminiClient({ apiKey, model: env.GEMINI_MODEL });
    const model = client.model ?? env.GEMINI_MODEL;
    const timeoutMs = Number.isFinite(deps.timeoutMs) && deps.timeoutMs > 0 ? deps.timeoutMs : AI_TIMEOUT_MS;

    const { systemInstruction, contents } = buildPrompt(input);

    let text;
    try {
      text = await callWithTimeout(client, { systemInstruction, contents, responseSchema: GEMINI_RESPONSE_SCHEMA }, timeoutMs);
    } catch (err) {
      const reason = classifyError(err);
      logger.warn('gemini request failed', { reason, status: Number(err?.status) || undefined });
      return notCompleted('unavailable', reason, model);
    }
    if (text === TIMED_OUT) {
      logger.warn('gemini request timed out', { timeoutMs });
      return notCompleted('unavailable', 'timeout', model);
    }
    if (typeof text !== 'string' || !text.trim()) return notCompleted('unavailable', 'empty_response', model);
    if (text.length > MAX_RESPONSE_CHARS) return notCompleted('unavailable', 'invalid_json', model);

    let raw;
    try {
      raw = JSON.parse(unfence(text));
    } catch {
      return notCompleted('unavailable', 'invalid_json', model);
    }

    const parsed = aiOutputSchema.safeParse(raw);
    if (!parsed.success) {
      logger.warn('gemini response failed schema validation', { issues: parsed.error.issues.length });
      return notCompleted('unavailable', 'schema_mismatch', model);
    }

    const { confidenceModifier, ...result } = parsed.data;
    const { mappings, removed } = filterMappings(result.mitreMappings);
    if (removed) logger.info('gemini mitre mappings removed', { removed });

    const verified = verifyIocs({ ...result, mitreMappings: mappings }, input);
    return {
      status: 'completed',
      model,
      result: verified.result,
      unverifiedIocsDropped: verified.dropped,
      confidenceModifier: clampModifier(confidenceModifier)
    };
  } catch (err) {
    logger.error('analyzeEmail internal error', { name: err?.name });
    return notCompleted('unavailable', 'internal_error');
  }
}

export default analyzeEmail;
