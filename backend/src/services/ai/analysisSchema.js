/**
 * Module D: the shape Gemini must return, as
 *   - GEMINI_RESPONSE_SCHEMA: sent to the model (structured output), and
 *   - aiOutputSchema: the Zod check we run on whatever comes back (LLM output is untrusted, TB8).
 *
 * Validation is lenient on size (long strings and arrays are truncated, unknown keys dropped)
 * and strict on type (wrong types or a missing summary / confidenceModifier fail).
 */
import { z } from 'zod';
import { Type } from '@google/genai';

export const MODIFIER_MIN = -10;
export const MODIFIER_MAX = 10;

export const LIMITS = Object.freeze({
  summary: 2000,
  shortText: 1000,
  item: 500,
  items: 15,
  mitre: 10
});

const text = (max) => z.string().transform((s) => s.trim().slice(0, max));
const list = (max = LIMITS.items) => z
  .array(z.string())
  .default([])
  .transform((a) => a.map((s) => s.trim().slice(0, LIMITS.item)).filter(Boolean).slice(0, max));

export const aiOutputSchema = z.object({
  summary: text(LIMITS.summary),
  phishingIndicators: list(),
  socialEngineeringTechniques: list(),
  impersonationAssessment: text(LIMITS.shortText).default(''),
  likelyObjective: text(LIMITS.shortText).default(''),
  becIndicators: list(),
  mitreMappings: z
    .array(z.object({ techniqueId: text(32), rationale: text(LIMITS.item) }))
    .default([])
    .transform((a) => a.slice(0, LIMITS.mitre * 3)),
  recommendedInvestigationSteps: list(),
  recommendedContainmentActions: list(),
  evidenceVsHypothesisNotes: list(),
  confidenceModifier: z.number()
});

/** Integer in [-10, 10]. Non-finite values become 0. */
export function clampModifier(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 0;
  return Math.min(MODIFIER_MAX, Math.max(MODIFIER_MIN, Math.round(value)));
}

const STR = { type: Type.STRING };
const STR_LIST = { type: Type.ARRAY, items: STR };

/** Gemini structured-output schema (OpenAPI subset). Mirrors aiOutputSchema. */
export const GEMINI_RESPONSE_SCHEMA = Object.freeze({
  type: Type.OBJECT,
  properties: {
    summary: STR,
    phishingIndicators: STR_LIST,
    socialEngineeringTechniques: STR_LIST,
    impersonationAssessment: STR,
    likelyObjective: STR,
    becIndicators: STR_LIST,
    mitreMappings: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: { techniqueId: STR, rationale: STR },
        required: ['techniqueId', 'rationale']
      }
    },
    recommendedInvestigationSteps: STR_LIST,
    recommendedContainmentActions: STR_LIST,
    evidenceVsHypothesisNotes: STR_LIST,
    confidenceModifier: { type: Type.INTEGER, minimum: MODIFIER_MIN, maximum: MODIFIER_MAX }
  },
  required: ['summary', 'confidenceModifier'],
  propertyOrdering: [
    'summary', 'phishingIndicators', 'socialEngineeringTechniques', 'impersonationAssessment',
    'likelyObjective', 'becIndicators', 'mitreMappings', 'recommendedInvestigationSteps',
    'recommendedContainmentActions', 'evidenceVsHypothesisNotes', 'confidenceModifier'
  ]
});
