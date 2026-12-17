// Scoring weights, category caps and bands. Source: docs/phase1/scoring-and-rules.md (approved).
// Weights here are the defaults; per-user overrides come from User.settings.scoring.

/** Default points per deterministic rule (pointsRaw before category caps). */
export const RULE_WEIGHTS = Object.freeze({
  'R-IMP-001': 12, 'R-IMP-002': 15, 'R-IMP-003': 12, 'R-IMP-004': 8, 'R-IMP-005': 15,
  'R-HDR-001': 8, 'R-HDR-002': 6,
  'R-URL-001': 12, 'R-URL-002': 12, 'R-URL-003': 6, 'R-URL-004': 5, 'R-URL-005': 4, 'R-URL-006': 8, 'R-URL-007': 12, 'R-URL-008': 12,
  'R-ATT-001': 18, 'R-ATT-002': 10, 'R-ATT-003': 5, 'R-ATT-004': 25, 'R-ATT-005': 15, 'R-ATT-006': 12, 'R-ATT-007': 20,
  'R-SE-001': 3, 'R-SE-002': 4, 'R-SE-003': 4, 'R-SE-004': 10, 'R-SE-005': 4, 'R-SE-006': 6
});

/** Maximum points per category after trimming (scoring engine, Phase 4, also uses these). */
export const CATEGORY_CAPS = Object.freeze({
  impersonation: 25,
  headerMismatch: 20,
  url: 25,
  attachment: 25,
  socialEngineering: 15,
  authentication: 15,
  threatIntel: 30
});

/** AI modifier is applied after the caps and clamped to this absolute value. */
export const AI_MODIFIER_MAX = 10;

/** Upper bound (inclusive) of each band. Above `high` is Critical (70-100). */
export const BANDS = Object.freeze({ low: 19, moderate: 39, high: 69 });
