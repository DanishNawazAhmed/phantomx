// Risk bands (scoring-and-rules.md §1): Low 0-19 | Moderate 20-39 | High 40-69 | Critical 70-100.
// Pure: no network, no database. Per-user overrides come from User.settings.scoring.bands.
import { BANDS } from '../../config/scoringDefaults.js';

export const DEFAULT_BANDS = Object.freeze({ low: BANDS.low, moderate: BANDS.moderate, high: BANDS.high });

/**
 * Reads one override from a Map (mongoose Map) or a plain object or mongoose nested object.
 * Keys that exist on Object.prototype ("__proto__", "constructor", ...) are never read,
 * so a crafted settings object cannot reach the prototype chain.
 * Returns undefined unless the value is a finite number.
 */
export function readSetting(source, key) {
  if (!source || typeof source !== 'object') return undefined;
  let value;
  if (source instanceof Map) value = source.get(key);
  else if (!(key in Object.prototype)) value = source[key];
  return Number.isFinite(value) ? value : undefined;
}

/** Keeps a number to an integer inside [min, max]. */
export function boundedInt(value, min, max) {
  return Math.min(max, Math.max(min, Math.round(value)));
}

/**
 * Returns the band cut-offs to use. Invalid input (not integers 0-99, or not strictly increasing)
 * falls back to the defaults as a whole, so a bad setting can never reorder the bands.
 */
export function resolveBands(input) {
  const low = readSetting(input, 'low');
  const moderate = readSetting(input, 'moderate');
  const high = readSetting(input, 'high');
  const valid = [low, moderate, high].every((v) => v !== undefined && Number.isInteger(v) && v >= 0 && v <= 99);
  if (valid && low < moderate && moderate < high) return { low, moderate, high };
  return { ...DEFAULT_BANDS };
}

/** Maps a 0-100 score to its band name. Edges are inclusive at the upper bound of each band. */
export function bandFor(score, bands = DEFAULT_BANDS) {
  if (score <= bands.low) return 'low';
  if (score <= bands.moderate) return 'moderate';
  if (score <= bands.high) return 'high';
  return 'critical';
}
