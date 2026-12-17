/**
 * Module E: threat intelligence orchestration.
 *
 *   runThreatIntel({ parsed, auth, rules, iocs, consent, userId? }) → { threatIntel: TiRecord[], tiBudget }
 *   lookupIndicator({ indicator, indicatorType, providers?, userId? }) → TiRecord[]
 *   getProviderStatus() → Promise<GET /threat-intel/status body>
 *
 * TiRecord = { provider, indicator, indicatorType, status, verdict, stats, checkedAt, cached }
 *
 * - consent !== true → zero network calls, zero cache reads.
 * - Providers run in parallel; each request ≤ 8 s; the whole step ≤ 20 s.
 * - Budget is spent only on cache misses (VT 4, URLhaus 5, AbuseIPDB 3).
 * - Every real request also takes from the shared daily provider budget
 *   (dailyQuota.js); exhausted → 'rate_limited' with reason 'daily_budget'.
 *   With `userId` (on-demand lookups and, since Phase 8 A4, investigations)
 *   it also takes from that user's daily cap → 'user_daily_budget'.
 * - Missing key → 'unconfigured' records, no request.
 * - Never throws; errors and timeouts are never 'clean'.
 */
import { getEnv } from '../../config/env.js';
import { logger } from '../../utils/logger.js';
import { lookupVirusTotal, VT_INDICATOR_TYPES } from './virusTotal.js';
import { lookupUrlhaus, URLHAUS_INDICATOR_TYPES } from './urlhaus.js';
import { lookupAbuseIpdb, ABUSEIPDB_INDICATOR_TYPES } from './abuseIpdb.js';
import { getCached, setCached, CACHE_TTL_SECONDS } from './cache.js';
import { BUDGETS, MAX_SKIPPED, planLookups, prepareIndicator } from './budget.js';
import { makeRecord, noteRateLimited, PER_REQUEST_TIMEOUT_MS, recentlyRateLimitedShared } from './providerHttp.js';
import { reserveProviderCall } from './dailyQuota.js';

export { sanitizeUrl } from './sanitizeUrl.js';
export { BUDGETS, prepareIndicator, planLookups } from './budget.js';

export const TI_STEP_TIMEOUT_MS = 20000;

// concurrency: VirusTotal's free tier is 4 requests/min, so its calls go one at
// a time and stop at the first 429 (the rest become rate_limited, no request).
export const PROVIDERS = Object.freeze([
  { name: 'virustotal', envKey: 'VT_API_KEY', budgetField: 'virusTotalUsed', types: VT_INDICATOR_TYPES, lookup: lookupVirusTotal, concurrency: 1 },
  { name: 'urlhaus', envKey: 'URLHAUS_API_KEY', budgetField: 'urlhausUsed', types: URLHAUS_INDICATOR_TYPES, lookup: lookupUrlhaus, concurrency: 5 },
  { name: 'abuseipdb', envKey: 'ABUSEIPDB_API_KEY', budgetField: 'abuseIpdbUsed', types: ABUSEIPDB_INDICATOR_TYPES, lookup: lookupAbuseIpdb, concurrency: 3 }
]);
export const PROVIDER_NAMES = Object.freeze(PROVIDERS.map((p) => p.name));

/** Rejected on-demand lookup input (controller maps it to 400). */
export class IndicatorRejectedError extends Error {
  constructor(reason) {
    super(`Indicator rejected: ${reason}`);
    this.name = 'IndicatorRejectedError';
    this.reason = reason;
  }
}

function apiKeyFor(provider) {
  try {
    return getEnv()[provider.envKey];
  } catch {
    return undefined; // invalid env: behave as unconfigured
  }
}

const emptyBudget = () => ({ virusTotalUsed: 0, urlhausUsed: 0, abuseIpdbUsed: 0, skipped: [] });

/** Cache first, then fetch misses in parallel; misses beyond `budget` are skipped. */
async function runProvider(provider, candidates, { budget, signal, timeoutMs, tiBudget, userId }) {
  const apiKey = apiKeyFor(provider);
  if (!apiKey) {
    return candidates.slice(0, budget).map((c) => makeRecord(provider.name, c.indicator, c.indicatorType, 'unconfigured'));
  }
  const cached = await Promise.all(candidates.map((c) => getCached(provider.name, c.indicatorType, c.indicator)));
  // The cache is shared by all users: a hit's original checkedAt is another user's lookup time.
  // The investigation stores the time it got the answer instead (Phase 6 review P6-1).
  const answeredAt = new Date();
  const slots = candidates.map((c, i) => ({ c, record: cached[i] ? { ...cached[i], checkedAt: answeredAt } : null }));
  const misses = [];
  for (const slot of slots) {
    if (slot.record) continue;
    if (misses.length < budget) misses.push(slot);
    else {
      slot.skippedForBudget = true;
      tiBudget.skipped.push({ indicator: slot.c.indicator, reason: `budget_exhausted_${provider.name}` });
    }
  }
  // Workers pull from the queue. Each real request first takes a unit of the
  // shared daily budget (dailyQuota.js). After a 429 or an exhausted daily
  // budget no further request is sent to this provider in this run (no
  // retries); the rest are marked rate_limited with the reason.
  let stopReason = null;
  let next = 0;
  const worker = async () => {
    while (next < misses.length) {
      const slot = misses[next++];
      const { indicator, indicatorType } = slot.c;
      if (stopReason) {
        slot.record = makeRecord(provider.name, indicator, indicatorType, 'rate_limited', 'unknown', { reason: stopReason });
        continue;
      }
      const denied = await reserveProviderCall(provider.name, { userId });
      if (denied) {
        stopReason = stopReason ?? denied;
        if (denied === 'daily_budget') await noteRateLimited(provider.name);
        tiBudget.skipped.push({ indicator, reason: `${denied}_${provider.name}` });
        slot.record = makeRecord(provider.name, indicator, indicatorType, 'rate_limited', 'unknown', { reason: denied });
        continue;
      }
      tiBudget[provider.budgetField] += 1;
      slot.record = await provider.lookup({ ...slot.c, apiKey, signal, timeoutMs });
      if (slot.record?.status === 'rate_limited') stopReason = stopReason ?? 'skipped_after_429';
      await setCached(slot.record);
    }
  };
  const workers = Math.max(1, Math.min(provider.concurrency ?? budget, misses.length));
  await Promise.all(Array.from({ length: workers }, worker));
  return slots.filter((s) => s.record).map((s) => s.record);
}

/**
 * Automatic lookups for one investigation. Never throws.
 * `userId` (the investigation's owner) makes every real request also count
 * against that user's daily cap (Phase 8 A4); over the cap the remaining
 * lookups become 'rate_limited' with reason 'user_daily_budget' and the
 * investigation is scored as partial.
 * `options` (timeouts) exists for tests; production callers pass nothing.
 */
export async function runThreatIntel({ parsed, auth, rules, iocs, consent, userId } = {}, options = {}) {
  void auth; // part of the shared signature; hops arrive through iocs (received_hop)
  const tiBudget = emptyBudget();
  if (consent !== true) {
    tiBudget.skipped.push({ indicator: '*', reason: 'no_consent' });
    return { threatIntel: [], tiBudget };
  }
  const stepTimeoutMs = Math.min(options.stepTimeoutMs ?? TI_STEP_TIMEOUT_MS, TI_STEP_TIMEOUT_MS);
  const timeoutMs = Math.min(options.timeoutMs ?? PER_REQUEST_TIMEOUT_MS, PER_REQUEST_TIMEOUT_MS);
  try {
    const plan = planLookups({ parsed, rules, iocs });
    tiBudget.skipped.push(...plan.skipped);
    const signal = AbortSignal.timeout(stepTimeoutMs);
    const perProvider = await Promise.all(
      PROVIDERS.map((p) =>
        runProvider(p, plan[p.name], { budget: BUDGETS[p.name], signal, timeoutMs, tiBudget, userId }).catch((err) => {
          logger.error('Threat intel provider step failed', { provider: p.name, name: err?.name });
          return [];
        })
      )
    );
    tiBudget.skipped = tiBudget.skipped.slice(0, MAX_SKIPPED);
    return { threatIntel: perProvider.flat(), tiBudget };
  } catch (err) {
    logger.error('Threat intel step failed', { name: err?.name });
    return { threatIntel: [], tiBudget };
  }
}

/**
 * On-demand lookup (POST /threat-intel/lookup). No per-investigation budget
 * (the route is rate limited); cache first. Real requests still take from the
 * shared daily budget and, when `userId` is given, from that user's daily cap.
 * Throws IndicatorRejectedError for unusable input (private IP, documentation
 * name, invalid value, unsupported provider/type).
 */
export async function lookupIndicator({ indicator, indicatorType, providers, userId } = {}, options = {}) {
  const prep = prepareIndicator(indicator, indicatorType);
  if (!prep.ok) throw new IndicatorRejectedError(prep.reason);
  const wanted = Array.isArray(providers) && providers.length ? new Set(providers) : null;
  const selected = PROVIDERS.filter((p) => p.types.includes(prep.indicatorType) && (!wanted || wanted.has(p.name)));
  if (!selected.length) throw new IndicatorRejectedError('no_provider_for_indicator_type');

  const timeoutMs = Math.min(options.timeoutMs ?? PER_REQUEST_TIMEOUT_MS, PER_REQUEST_TIMEOUT_MS);
  const signal = AbortSignal.timeout(Math.min(options.stepTimeoutMs ?? TI_STEP_TIMEOUT_MS, TI_STEP_TIMEOUT_MS));
  const candidate = { indicator: prep.indicator, indicatorType: prep.indicatorType };
  const tiBudget = emptyBudget();
  const results = await Promise.all(
    selected.map((p) =>
      runProvider(p, [candidate], { budget: 1, signal, timeoutMs, tiBudget, userId }).catch((err) => {
        logger.error('Threat intel lookup failed', { provider: p.name, name: err?.name });
        return [makeRecord(p.name, candidate.indicator, candidate.indicatorType, 'error', 'unknown', { reason: 'internal' })];
      })
    )
  );
  return results.flat();
}

/**
 * Body for GET /threat-intel/status: booleans only, never key values.
 * recentRateLimited is shared across instances through MongoDB (Phase 8 A5).
 */
export async function getProviderStatus() {
  const recent = await Promise.all(PROVIDERS.map((p) => recentlyRateLimitedShared(p.name)));
  return {
    providers: PROVIDERS.map((p, i) => ({
      provider: p.name,
      configured: Boolean(apiKeyFor(p)),
      recentRateLimited: recent[i]
    })),
    budgets: {
      virusTotalPerInvestigation: BUDGETS.virustotal,
      urlhausPerInvestigation: BUDGETS.urlhaus,
      abuseIpdbPerInvestigation: BUDGETS.abuseipdb
    },
    cacheTtlHours: CACHE_TTL_SECONDS / 3600
  };
}

export default runThreatIntel;
