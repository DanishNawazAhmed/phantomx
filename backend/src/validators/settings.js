import { z } from 'zod';
import {
  RULE_IDS, CATEGORY_KEYS, WEIGHT_MIN, WEIGHT_MAX, CAP_MIN, CAP_MAX, BAND_MIN, BAND_MAX
} from '../services/scoring/settingsBounds.js';

const intIn = (min, max) => z.number().int().min(min).max(max);

/** Strict object with every known key optional, so unknown keys (including "__proto__") are rejected. */
const knownKeys = (keys, valueSchema) => z.object(Object.fromEntries(keys.map((k) => [k, valueSchema.optional()]))).strict();

const bandsSchema = z
  .object({ low: intIn(BAND_MIN, BAND_MAX), moderate: intIn(BAND_MIN, BAND_MAX), high: intIn(BAND_MIN, BAND_MAX) })
  .strict()
  .refine((b) => b.low < b.moderate && b.moderate < b.high, { message: 'Bands must be strictly increasing: low < moderate < high' });

/**
 * PUT /api/settings/scoring. Each section that is present replaces the stored one;
 * `null` resets that section to the defaults; omitted sections are left unchanged.
 */
export const scoringBodySchema = z
  .object({
    ruleWeights: knownKeys(RULE_IDS, intIn(WEIGHT_MIN, WEIGHT_MAX)).nullable().optional(),
    categoryCaps: knownKeys(CATEGORY_KEYS, intIn(CAP_MIN, CAP_MAX)).nullable().optional(),
    bands: bandsSchema.nullable().optional(),
    aiModifierEnabled: z.boolean().nullable().optional()
  })
  .strict()
  .refine((b) => Object.keys(b).length > 0, { message: 'Provide at least one section to update' });

/** PUT /api/settings/preferences. */
export const preferencesBodySchema = z.object({ externalLookupDefault: z.boolean() }).strict();
