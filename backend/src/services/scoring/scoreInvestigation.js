// Module F: deterministic risk score (scoring-and-rules.md §1-4).
// Pure: no network, no database, no randomness. Same inputs always give the same output.
import { CATEGORY_CAPS, RULE_WEIGHTS, AI_MODIFIER_MAX } from '../../config/scoringDefaults.js';
import { resolveBands, bandFor, readSetting, boundedInt } from './bands.js';

export const AUTH_DISCLAIMER = 'Header-Observed (Unverified Independently)';

// Order of categories in the breakdown and in the sum.
const CATEGORY_ORDER = ['impersonation', 'headerMismatch', 'url', 'attachment', 'socialEngineering', 'authentication', 'threatIntel'];
const RULE_CATEGORIES = new Set(['impersonation', 'headerMismatch', 'url', 'attachment', 'socialEngineering']);
const AUTH_RESULTS = new Set(['pass', 'fail', 'softfail', 'neutral', 'none', 'unknown']);
const PROVIDER_ORDER = { virustotal: 0, urlhaus: 1, abuseipdb: 2 };

// Overrides are clamped to these bounds, so one user setting cannot push the score far out of range.
const CAP_OVERRIDE_MAX = 100;
const WEIGHT_OVERRIDE_MAX = 50;

// §2 authentication points. neutral, unknown and pass are 0.
const AUTH_POINTS = {
  spf: { fail: 6, softfail: 3, none: 2 },
  dkim: { fail: 6, softfail: 3, none: 2 },
  dmarc: { fail: 8, softfail: 4, none: 2 }
};
const AUTH_MEANING = {
  fail: 'the check failed',
  softfail: 'the check was marked as probably not authorised',
  none: 'no result was published or recorded'
};
const DKIM_ALIGNMENT_POINTS = 4;

const TI_AI_MODIFIER_FACTOR = 'ai.confidence';

function compareText(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function clampScore(value) {
  return Math.min(100, Math.max(0, value));
}

/** Clamps an AI integer proposal to ±AI_MODIFIER_MAX. Returns 0 for anything that is not a finite number. */
export function clampAiModifier(value) {
  if (!Number.isFinite(value)) return 0;
  return boundedInt(value, -AI_MODIFIER_MAX, AI_MODIFIER_MAX);
}

function capFor(settings, category) {
  const override = readSetting(settings?.categoryCaps, category);
  if (override === undefined) return CATEGORY_CAPS[category];
  return boundedInt(override, 0, CAP_OVERRIDE_MAX);
}

function weightFor(rule, settings) {
  const override = readSetting(settings?.ruleWeights, rule.ruleId);
  if (override !== undefined) return boundedInt(override, 0, WEIGHT_OVERRIDE_MAX);
  if (Number.isFinite(rule.weight)) return Math.max(0, rule.weight);
  return RULE_WEIGHTS[rule.ruleId] ?? 0;
}

function withCapNote(justification, capApplied, cap) {
  return capApplied ? `${justification} Trimmed to fit the category cap of ${cap}.` : justification;
}

/**
 * §1.1 cap trimming: sort by pointsRaw descending, then factorId ascending.
 * Walk the list with a running headroom. pointsApplied = min(pointsRaw, headroom).
 */
function trimCategory(items, cap) {
  const sorted = [...items].sort((a, b) => (b.pointsRaw - a.pointsRaw) || compareText(a.factorId, b.factorId));
  let headroom = cap;
  return sorted.map((item) => {
    const pointsApplied = Math.max(0, Math.min(item.pointsRaw, headroom));
    headroom -= pointsApplied;
    const capApplied = pointsApplied < item.pointsRaw;
    return {
      ...item,
      pointsApplied,
      capApplied,
      justification: withCapNote(item.justification, capApplied, cap)
    };
  });
}

/** Normalises one auth result word. Anything unknown or missing counts as "unknown" (0 points). */
function normaliseResult(value) {
  const word = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return AUTH_RESULTS.has(word) ? word : 'unknown';
}

/**
 * DKIM can carry several signatures. A pass on any signature counts as pass. Otherwise the worst
 * result counts. An empty or missing list is unknown (0 points), per the missing-data rule.
 */
function dkimResult(dkim) {
  if (!Array.isArray(dkim) || dkim.length === 0) return 'unknown';
  const results = dkim.map((entry) => normaliseResult(entry?.result));
  if (results.includes('pass')) return 'pass';
  return results.reduce((worst, r) => (pointsOf('dkim', r) > pointsOf('dkim', worst) ? r : worst), 'unknown');
}

function pointsOf(method, result) {
  return AUTH_POINTS[method]?.[result] ?? 0;
}

function authItems(authResults) {
  if (!authResults || typeof authResults !== 'object') return [];
  const results = {
    spf: normaliseResult(authResults.spf?.result),
    dkim: dkimResult(authResults.dkim),
    dmarc: normaliseResult(authResults.dmarc?.result)
  };
  const names = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC' };
  const items = [];
  for (const method of ['spf', 'dkim', 'dmarc']) {
    const result = results[method];
    const points = pointsOf(method, result);
    if (points <= 0) continue;
    items.push({
      factorId: `auth.${method}`,
      category: 'authentication',
      source: 'auth',
      label: `${AUTH_DISCLAIMER}: ${names[method]} ${result}`,
      pointsRaw: points,
      justification: `${names[method]} is recorded as "${result}" (${AUTH_MEANING[result]}) in the message headers. ${AUTH_DISCLAIMER}: PhantomX did not re-check this with the sending domain.`
    });
  }
  if (authResults.alignment?.dkimAligned === false) {
    items.push({
      factorId: 'auth.dkimAlignment',
      category: 'authentication',
      source: 'auth',
      label: `${AUTH_DISCLAIMER}: DKIM domain not aligned with sender`,
      pointsRaw: DKIM_ALIGNMENT_POINTS,
      justification: `A DKIM signature passed, but the domain that signed it does not match the sender's domain, so the pass does not prove the sender. ${AUTH_DISCLAIMER}.`
    });
  }
  return items;
}

/**
 * §3 points for one TI record. Only status 'ok' counts. Errors, timeouts, not_found and
 * unconfigured are 0 (never "clean", never a score).
 */
export function tiPoints(record) {
  if (!record || record.status !== 'ok') return 0;
  const stats = record.stats && typeof record.stats === 'object' ? record.stats : {};
  if (record.provider === 'virustotal') {
    const malicious = Math.max(0, Number(stats.malicious) || 0);
    const suspicious = Math.max(0, Number(stats.suspicious) || 0);
    if (malicious >= 6) return 25;
    if (malicious >= 3) return 18;
    if (malicious >= 1) return 10;
    if (suspicious >= 1) return 4;
    return 0;
  }
  if (record.provider === 'urlhaus') {
    const listed = record.verdict === 'malicious' || ['online', 'offline'].includes(stats.urlStatus);
    return listed ? 20 : 0;
  }
  if (record.provider === 'abuseipdb') {
    const score = Number(stats.abuseConfidenceScore);
    if (!Number.isFinite(score)) return 0;
    if (score >= 75) return 20;
    if (score >= 50) return 12;
    if (score >= 25) return 5;
    return 0;
  }
  return 0;
}

const TI_LABELS = { virustotal: 'VirusTotal', urlhaus: 'URLhaus', abuseipdb: 'AbuseIPDB' };

function shortText(value, max = 200) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 3)}...` : text;
}

function tiJustification(record, points) {
  const name = TI_LABELS[record.provider] ?? record.provider;
  const subject = shortText(record.indicator);
  if (record.provider === 'virustotal') {
    const m = Number(record.stats?.malicious) || 0;
    if (points === 4) return `${name} has no engine flagging ${subject} as malicious, but at least one marks it suspicious.`;
    return `${name} reports ${m} engine(s) flagging ${subject} as malicious. Highest result among the providers that checked it.`;
  }
  if (record.provider === 'urlhaus') return `${name} lists ${subject} as malware or phishing. Highest result among the providers that checked it.`;
  const score = Number(record.stats?.abuseConfidenceScore) || 0;
  return `${name} gives ${subject} an abuse confidence score of ${score} out of 100. Highest result among the providers that checked it.`;
}

/**
 * §3 one indicator, one score: records for the same indicator are grouped, and only the highest
 * points count. Ties go to the provider order in PROVIDER_ORDER, so the result is deterministic.
 */
function threatIntelItems(threatIntel) {
  if (!Array.isArray(threatIntel)) return [];
  const groups = new Map();
  for (const record of threatIntel) {
    if (!record || typeof record !== 'object') continue;
    const key = `${record.indicatorType}\u0000${record.indicator}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(record);
  }
  const items = [];
  for (const records of groups.values()) {
    const scored = records
      .map((record) => ({ record, points: tiPoints(record) }))
      .sort((a, b) => (b.points - a.points)
        || ((PROVIDER_ORDER[a.record.provider] ?? 9) - (PROVIDER_ORDER[b.record.provider] ?? 9)));
    const best = scored[0];
    if (!best || best.points <= 0) continue;
    const { record, points } = best;
    items.push({
      factorId: `ti.${record.provider}.${record.indicatorType}`,
      category: 'threatIntel',
      source: 'threatIntel',
      label: `${TI_LABELS[record.provider] ?? record.provider} flagged this ${record.indicatorType}`,
      pointsRaw: points,
      justification: tiJustification(record, points)
    });
  }
  return items;
}

/**
 * @param {object} input
 * @param {object[]} input.rules fired rules from runRules()
 * @param {object|null} input.auth analyzeAuth() output (or its authResults)
 * @param {object[]} [input.threatIntel] TiRecord[]
 * @param {object|null} [input.ai] AiAnalysis, or null for the base score
 * @param {object} [input.settings] User.settings.scoring (Map or plain object values)
 * @returns {{ riskScore: number, riskLevel: string, scoreBreakdown: object[], baseScore: number }}
 */
export function scoreInvestigation({ rules = [], auth = null, threatIntel = [], ai = null, settings } = {}) {
  if (!Array.isArray(rules)) throw new TypeError('scoreInvestigation expects rules as an array');
  const authResults = auth && typeof auth === 'object' && 'authResults' in auth ? auth.authResults : auth;

  const byCategory = new Map(CATEGORY_ORDER.map((c) => [c, []]));
  for (const rule of rules) {
    if (!rule || !RULE_CATEGORIES.has(rule.category)) continue;
    byCategory.get(rule.category).push({
      factorId: rule.ruleId,
      category: rule.category,
      source: 'rule',
      label: rule.name,
      pointsRaw: weightFor(rule, settings),
      justification: rule.description || `${rule.name} matched.`
    });
  }
  for (const item of authItems(authResults)) byCategory.get('authentication').push(item);
  for (const item of threatIntelItems(threatIntel)) byCategory.get('threatIntel').push(item);

  const scoreBreakdown = [];
  let baseScore = 0;
  for (const category of CATEGORY_ORDER) {
    const trimmed = trimCategory(byCategory.get(category), capFor(settings, category));
    for (const item of trimmed) baseScore += item.pointsApplied;
    scoreBreakdown.push(...trimmed);
  }

  // §4 AI modifier. Applied after the caps, only when the analysis completed and the user has not turned it off.
  // AI cannot raise a base score of 0: without deterministic signals it adds nothing.
  const aiEnabled = settings?.aiModifierEnabled !== false;
  let aiApplied = 0;
  if (ai && ai.status === 'completed' && aiEnabled) {
    const proposal = Number.isFinite(ai.confidenceModifier) ? Math.round(ai.confidenceModifier) : 0;
    if (proposal !== 0) {
      let applied = clampAiModifier(proposal);
      let capApplied = applied !== proposal;
      if (baseScore === 0 && applied !== 0) {
        applied = 0;
        capApplied = true;
      }
      aiApplied = applied;
      const note = baseScore === 0
        ? 'No deterministic signal was found, so the AI proposal cannot change the score.'
        : `Proposed adjustment of ${proposal}, limited to ±${AI_MODIFIER_MAX}.`;
      scoreBreakdown.push({
        factorId: TI_AI_MODIFIER_FACTOR,
        category: 'aiModifier',
        source: 'ai',
        label: 'AI analysis adjustment',
        pointsRaw: proposal,
        pointsApplied: applied,
        capApplied,
        justification: `${note} AI reads the email as untrusted text and cannot override the rules.`
      });
    }
  }

  const riskScore = clampScore(baseScore + aiApplied);
  return {
    riskScore,
    riskLevel: bandFor(riskScore, resolveBands(settings?.bands)),
    scoreBreakdown,
    baseScore
  };
}

export default scoreInvestigation;
