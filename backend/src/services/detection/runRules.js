// Deterministic rule engine. Pure: no network, no database, no randomness.
// Returns only the rules that fired, in catalogue order. Scoring (caps, bands) happens later.
import { PROTECTED_BRANDS, SUSPICIOUS_TLDS, URL_SHORTENERS, FREE_MAIL_DOMAINS } from '../../config/brands.js';
import { RULE_WEIGHTS } from '../../config/scoringDefaults.js';
import { impersonationRules } from './rules/impersonation.js';
import { headerRules } from './rules/headers.js';
import { urlRules } from './rules/urls.js';
import { attachmentRules } from './rules/attachments.js';
import { socialEngineeringRules } from './rules/socialEngineering.js';

const ALL_RULES = [
  ...impersonationRules,
  ...headerRules,
  ...urlRules,
  ...attachmentRules,
  ...socialEngineeringRules
];

const lowerList = (list) => list.map((x) => String(x).toLowerCase());

/**
 * @param {object|string[]} [input] `{ protectedBrands, suspiciousTlds, shorteners, freeMail }`; missing keys use the defaults.
 *   An array is taken as the protected brand list.
 */
function resolveBrands(input) {
  if (Array.isArray(input)) return resolveBrands({ protectedBrands: input });
  const src = input ?? {};
  return {
    protectedBrands: lowerList(src.protectedBrands ?? PROTECTED_BRANDS),
    suspiciousTlds: lowerList(src.suspiciousTlds ?? SUSPICIOUS_TLDS),
    shorteners: lowerList(src.shorteners ?? URL_SHORTENERS),
    freeMail: lowerList(src.freeMail ?? FREE_MAIL_DOMAINS)
  };
}

/**
 * @param {object} parsed ParsedEmail from parseEmail()
 * @param {object} [auth] authentication result from analyzeAuth(); not used by Phase 3 rules, kept for the Phase 4 scorer
 * @param {{ brands?: object|string[], ruleWeights?: Record<string, number> }} [options]
 * @returns {{ ruleId: string, name: string, category: string, severity: string, weight: number, evidence: object, description: string }[]}
 */
export function runRules(parsed, auth = null, options = {}) {
  if (!parsed || typeof parsed !== 'object') throw new TypeError('runRules expects a parsed email object');
  const brands = resolveBrands(options.brands);
  const weights = { ...RULE_WEIGHTS, ...(options.ruleWeights ?? {}) };
  const ctx = { parsed, auth, brands };

  const fired = [];
  for (const rule of ALL_RULES) {
    const evidence = rule.evaluate(ctx);
    if (!evidence) continue;
    fired.push({
      ruleId: rule.id,
      name: rule.name,
      category: rule.category,
      severity: rule.severity,
      weight: weights[rule.id],
      evidence,
      description: rule.description
    });
  }
  return fired;
}

export const RULE_IDS = Object.freeze(ALL_RULES.map((r) => r.id));
