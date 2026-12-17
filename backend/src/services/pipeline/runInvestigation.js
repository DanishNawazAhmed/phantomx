// Phase 4 pipeline: parse → auth → rules → IOCs → threat intel → MITRE → base score → AI → final score.
// Pure orchestration: no database writes (the controller persists the result). Never throws on
// threat-intel or AI failure; only invalid input (from parseEmail) or a bad source throws.
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseEmail } from '../email/parseEmail.js';
import { analyzeAuth } from '../email/authForensics.js';
import { runRules } from '../detection/runRules.js';
import { extractIocs } from '../ioc/extractIocs.js';
import { sanitizeUrl } from '../threat-intelligence/sanitizeUrl.js';
import { scoreInvestigation, clampAiModifier } from '../scoring/scoreInvestigation.js';
import { readSetting, boundedInt } from '../scoring/bands.js';
import { RULE_WEIGHTS } from '../../config/scoringDefaults.js';
import { logger } from '../../utils/logger.js';

const SOURCES = new Set(['upload', 'paste', 'mailbox']);
const AI_STATUSES = new Set(['completed', 'unavailable', 'unconfigured', 'skipped_no_consent']);
const UNAVAILABLE_TI = new Set(['unavailable', 'rate_limited', 'error', 'unconfigured']);
const UNAVAILABLE_AI = new Set(['unavailable', 'unconfigured']);
const VERDICT_RANK = { malicious: 3, suspicious: 2, clean: 1, unknown: 0 };
const KEY_SEP = '\u0000';

// Outer deadlines. Vercel allows 60 s; these keep the whole run well inside it.
const TI_TIMEOUT_MS = 20_000;
const AI_TIMEOUT_MS = 20_000;
const MITRE_TIMEOUT_MS = 5_000;

// Stored header limits (Mongo 16 MB document limit).
const HEADER_LIMIT = 300;
const HEADER_VALUE_BYTES = 4096;
const HEADER_KEY_CHARS = 256;

const TIMED_OUT = Symbol('timed-out');

function truncateBytes(text, maxBytes) {
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  // Cut on bytes, then drop a partial trailing character (replacement char).
  return Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8').replace(/�+$/, '');
}

/** Caps headers.raw: at most HEADER_LIMIT entries, each value at most HEADER_VALUE_BYTES bytes. */
export function capHeaders(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.slice(0, HEADER_LIMIT).map((h) => ({
    key: truncateBytes(String(h?.key ?? ''), HEADER_KEY_CHARS),
    value: truncateBytes(String(h?.value ?? ''), HEADER_VALUE_BYTES)
  }));
}

/** Copies only the known rule-weight overrides (Map or plain object) into a plain, bounded object. */
function plainRuleWeights(source) {
  const out = {};
  for (const ruleId of Object.keys(RULE_WEIGHTS)) {
    const value = readSetting(source, ruleId);
    if (value !== undefined) out[ruleId] = boundedInt(value, 0, 50);
  }
  return out;
}

function emptyBudget(skipped = []) {
  return { virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped };
}

/** Loads an optional module by relative path. Returns null while the module has not been written yet. */
async function loadOptional(relativePath, exportName) {
  const url = new URL(relativePath, import.meta.url);
  if (!existsSync(fileURLToPath(url))) {
    logger.warn('pipeline module not available', { module: relativePath });
    return null;
  }
  const mod = await import(url.href);
  return typeof mod[exportName] === 'function' ? mod[exportName] : null;
}

/** Runs work with a deadline. Never rejects: a timeout or error comes back as { ok: false, reason }. */
async function withDeadline(work, ms) {
  let timer;
  const deadline = new Promise((resolve) => {
    timer = setTimeout(() => resolve(TIMED_OUT), ms);
    timer.unref?.();
  });
  try {
    const value = await Promise.race([Promise.resolve().then(work), deadline]);
    if (value === TIMED_OUT) return { ok: false, reason: 'timeout' };
    return { ok: true, value };
  } catch {
    return { ok: false, reason: 'error' };
  } finally {
    clearTimeout(timer);
  }
}

function normaliseAi(value) {
  const status = AI_STATUSES.has(value.status) ? value.status : 'unavailable';
  return {
    status,
    ...(status !== value.status ? { reason: 'invalid_status' } : {}),
    ...(value.reason !== undefined && status === value.status ? { reason: String(value.reason) } : {}),
    ...(value.model ? { model: String(value.model) } : {}),
    ...(value.result ? { result: value.result } : {}),
    unverifiedIocsDropped: Array.isArray(value.unverifiedIocsDropped) ? value.unverifiedIocsDropped.map(String) : [],
    // Only a completed analysis carries a modifier; anything else is stored as 0.
    confidenceModifier: status === 'completed' ? clampAiModifier(value.confidenceModifier) : 0
  };
}

/** Verdict for one IOC, or undefined. URL IOCs try the sanitised URL first, then the host (domain-only lookups). */
function reputationFor(ioc, worst) {
  const direct = worst.get(`${ioc.type}${KEY_SEP}${ioc.value}`);
  if (direct || ioc.type !== 'url') return direct;
  const s = sanitizeUrl(ioc.value);
  if (!s?.ok) return undefined;
  if (!s.domainOnly && s.url) return worst.get(`url${KEY_SEP}${s.url}`);
  if (s.domainOnly && s.host) return worst.get(`domain${KEY_SEP}${s.host}`);
  return undefined;
}

/** Worst verdict per indicator. Records always exist for a checked indicator, so an unknown verdict is recorded, not dropped. */
function worstVerdictByIndicator(threatIntel) {
  const worst = new Map();
  for (const record of threatIntel) {
    if (!record || typeof record !== 'object') continue;
    const key = `${record.indicatorType}${KEY_SEP}${record.indicator}`;
    const verdict = Object.hasOwn(VERDICT_RANK, record.verdict) ? record.verdict : 'unknown';
    const current = worst.get(key);
    if (!current || VERDICT_RANK[verdict] > VERDICT_RANK[current]) worst.set(key, verdict);
  }
  return worst;
}

/**
 * @param {object} args
 * @param {Buffer|string} args.input raw .eml bytes/text, or a pasted body
 * @param {boolean} args.consent external lookups allowed (TI and AI run only when true)
 * @param {object} [args.settings] User.settings.scoring (plain object or Map values)
 * @param {number} [args.maxBytes] upload size limit passed to parseEmail
 * @param {'upload'|'paste'|'mailbox'} args.source
 * @param {string} [args.userId] owner; TI lookups count against this user's daily cap (Phase 8 A4)
 * @param {object} [deps] injected steps, used by tests; defaults load the real modules
 * @returns {Promise<{ investigation: object, iocs: object[] }>}
 */
export async function runInvestigation({ input, consent = false, settings, maxBytes, source, userId } = {}, deps = {}) {
  if (!SOURCES.has(source)) throw new TypeError(`runInvestigation: source must be one of ${[...SOURCES].join(', ')}`);
  const externalLookupConsent = consent === true;

  // Invalid input throws here (400 INVALID_EMAIL). Nothing after this throws for TI/AI failures.
  const parsed = await parseEmail(input, { maxBytes });
  const auth = analyzeAuth(parsed);
  const rules = runRules(parsed, auth, { ruleWeights: plainRuleWeights(settings?.ruleWeights) });
  const iocs = extractIocs(parsed, auth);

  // Threat intel (Module E): only with consent. Without consent, no call is made at all.
  let threatIntel = [];
  let tiBudget = emptyBudget([{ indicator: '*', reason: 'no_consent' }]);
  let tiUnavailable = false;
  if (externalLookupConsent) {
    const runThreatIntel = deps.runThreatIntel ?? await loadOptional('../threat-intelligence/index.js', 'runThreatIntel');
    const result = runThreatIntel
      ? await withDeadline(() => runThreatIntel({ parsed, auth, rules, iocs, consent: true, ...(userId ? { userId: String(userId) } : {}) }), deps.tiTimeoutMs ?? TI_TIMEOUT_MS)
      : { ok: false, reason: 'module_missing' };
    if (result.ok && result.value && Array.isArray(result.value.threatIntel)) {
      threatIntel = result.value.threatIntel;
      tiBudget = result.value.tiBudget ?? emptyBudget();
    } else {
      tiUnavailable = true;
      tiBudget = emptyBudget([{ indicator: '*', reason: result.reason ?? 'unavailable' }]);
    }
  }

  // MITRE mapping (Module H). Sync in its contract, but awaited so either form works.
  const mapMitre = deps.mapMitre ?? await loadOptional('../mitre/mapMitre.js', 'mapMitre');
  let mitreMappings = [];
  if (mapMitre) {
    const result = await withDeadline(
      () => mapMitre({ parsed, auth, rules, iocs, threatIntel }),
      MITRE_TIMEOUT_MS
    );
    if (result.ok && Array.isArray(result.value)) mitreMappings = result.value;
    else logger.warn('MITRE mapping unavailable', { reason: result.reason ?? 'invalid_result' });
  }

  // Base score: deterministic signals only (AI = null).
  const scoreInputs = { rules, auth, threatIntel, settings };
  const base = scoreInvestigation({ ...scoreInputs, ai: null });

  // Gemini analysis (Module D): only with consent.
  let aiAnalysis;
  if (externalLookupConsent) {
    const analyzeEmail = deps.analyzeEmail ?? await loadOptional('../ai/analyzeEmail.js', 'analyzeEmail');
    const result = analyzeEmail
      ? await withDeadline(
        () => analyzeEmail({ parsed, auth, rules, iocs, threatIntel, mitreMappings, baseScore: base.riskScore, consent: true }),
        deps.aiTimeoutMs ?? AI_TIMEOUT_MS
      )
      : { ok: false, reason: 'module_missing' };
    aiAnalysis = result.ok && result.value && typeof result.value === 'object'
      ? normaliseAi(result.value)
      : { status: 'unavailable', reason: result.reason ?? 'unavailable', unverifiedIocsDropped: [], confidenceModifier: 0 };
  } else {
    aiAnalysis = { status: 'skipped_no_consent', unverifiedIocsDropped: [], confidenceModifier: 0 };
  }

  // Final score: base plus the clamped AI modifier (if completed and enabled).
  const final = scoreInvestigation({ ...scoreInputs, ai: aiAnalysis });

  // Reputation from TI verdicts: worst verdict wins; IOCs with no TI record stay not_checked.
  // TI looks up sanitised URLs (tokens and session params stripped), and some URLs as their host only.
  // So a URL IOC is matched on the same form the TI module used.
  const worst = worstVerdictByIndicator(threatIntel);
  const updatedIocs = iocs.map((ioc) => {
    const verdict = reputationFor(ioc, worst);
    return verdict ? { ...ioc, reputationStatus: verdict } : ioc;
  });

  // Partial only when TI or AI is unavailable (spec). A MITRE gap is logged but does not change status.
  const partial = tiUnavailable
    || threatIntel.some((r) => UNAVAILABLE_TI.has(r?.status))
    || UNAVAILABLE_AI.has(aiAnalysis.status);

  const investigation = {
    source,
    status: partial ? 'partial' : 'completed',
    externalLookupConsent,
    email: {
      subject: parsed.subject,
      messageId: parsed.messageId,
      date: parsed.date,
      from: parsed.from,
      to: parsed.to,
      replyTo: parsed.replyTo,
      returnPath: parsed.returnPath,
      textBody: parsed.textBody,
      htmlBody: parsed.htmlBody,
      urls: parsed.urls,
      attachments: parsed.attachments,
      sizeBytes: parsed.sizeBytes
    },
    headers: {
      raw: capHeaders(parsed.headers?.raw),
      receivedHops: auth.receivedHops ?? []
    },
    authResults: auth.authResults,
    detections: rules,
    threatIntel,
    tiBudget,
    mitreMappings,
    riskScore: final.riskScore,
    riskLevel: final.riskLevel,
    scoreBreakdown: final.scoreBreakdown,
    aiAnalysis,
    parseStatus: parsed.parseStatus,
    parseWarnings: parsed.parseWarnings
  };

  return { investigation, iocs: updatedIocs };
}

export default runInvestigation;
