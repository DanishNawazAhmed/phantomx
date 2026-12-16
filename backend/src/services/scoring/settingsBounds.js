/**
 * Settings: per-user scoring overrides (architecture-and-contracts.md §4.7, Phase 5 contract).
 *
 * This file is the single source of the allowed ranges for PUT /api/settings/scoring:
 *   rule weights   integers 0-30, keys only from RULE_WEIGHTS
 *   category caps  integers 0-50, keys only from CATEGORY_CAPS
 *   bands          integers 1-99, strictly increasing low < moderate < high
 *   aiModifierEnabled  boolean
 *
 * The scoring engine (scoreInvestigation.js) clamps stored values to wider limits as a second line
 * of defence, so an old stored value can never break scoring. For any value accepted here, the
 * "effective" output below is exactly what the engine applies.
 * Pure functions, no database access.
 */
import { RULE_WEIGHTS, CATEGORY_CAPS, BANDS, AI_MODIFIER_MAX } from '../../config/scoringDefaults.js';
import { readSetting, resolveBands, boundedInt } from './bands.js';

export const WEIGHT_MIN = 0;
export const WEIGHT_MAX = 30;
export const CAP_MIN = 0;
export const CAP_MAX = 50;
export const BAND_MIN = 1;
export const BAND_MAX = 99;

export const RULE_IDS = Object.freeze(Object.keys(RULE_WEIGHTS));
export const CATEGORY_KEYS = Object.freeze(Object.keys(CATEGORY_CAPS));

export function scoringDefaults() {
  return {
    ruleWeights: { ...RULE_WEIGHTS },
    categoryCaps: { ...CATEGORY_CAPS },
    bands: { ...BANDS },
    aiModifierEnabled: true,
    aiModifierMax: AI_MODIFIER_MAX
  };
}

/** Known keys only, finite numbers only (Map or plain object in). */
function pickNumbers(source, keys) {
  const out = {};
  for (const key of keys) {
    const v = readSetting(source, key);
    if (v !== undefined) out[key] = v;
  }
  return out;
}

/** The user's stored overrides as plain JSON (unknown keys are ignored). */
export function scoringOverrides(scoring) {
  const s = scoring ?? {};
  const bands = s.bands ? { low: s.bands.low, moderate: s.bands.moderate, high: s.bands.high } : { ...BANDS };
  return {
    ruleWeights: pickNumbers(s.ruleWeights, RULE_IDS),
    categoryCaps: pickNumbers(s.categoryCaps, CATEGORY_KEYS),
    bands,
    aiModifierEnabled: s.aiModifierEnabled !== false
  };
}

/** What the scoring engine will use for new investigations. */
export function effectiveScoring(scoring) {
  const o = scoringOverrides(scoring);
  const ruleWeights = { ...RULE_WEIGHTS };
  for (const [k, v] of Object.entries(o.ruleWeights)) ruleWeights[k] = boundedInt(v, WEIGHT_MIN, WEIGHT_MAX);
  const categoryCaps = { ...CATEGORY_CAPS };
  for (const [k, v] of Object.entries(o.categoryCaps)) categoryCaps[k] = boundedInt(v, CAP_MIN, CAP_MAX);
  return {
    ruleWeights,
    categoryCaps,
    bands: resolveBands(o.bands),
    aiModifierEnabled: o.aiModifierEnabled,
    aiModifierMax: AI_MODIFIER_MAX
  };
}
