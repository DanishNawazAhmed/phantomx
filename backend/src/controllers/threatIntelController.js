import mongoose from 'mongoose';
import { Investigation } from '../models/Investigation.js';
import { badRequest } from '../utils/httpError.js';
import { getProviderStatus, IndicatorRejectedError, lookupIndicator } from '../services/threat-intelligence/index.js';

const REJECT_MESSAGES = {
  private_or_reserved_ip: 'Private or reserved IP addresses are never sent to threat intelligence providers',
  reserved_for_documentation: 'Documentation names and addresses (example.*, .test, TEST-NET) are not looked up',
  non_public_host: 'The host is not public (internal name, IPv6 or non-canonical IP form) and is not looked up',
  non_canonical_ip_host: 'The URL host is written as a non-canonical IP form and is not looked up',
  private_link_ip_host: 'Private reset/auth links on IP hosts are not looked up',
  no_provider_for_indicator_type: 'None of the requested providers supports this indicator type'
};

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * GET /threat-intel — TI records from the caller's own investigations only
 * (Investigation.threatIntel), one row per { provider, indicatorType,
 * indicator } with the latest check and every investigation it appeared in.
 */
export async function listThreatIntel(req, res) {
  const { page, limit, provider, verdict, indicatorType, q } = req.valid.query;
  const userId = new mongoose.Types.ObjectId(req.user.id);

  // provider/type/indicator are the group key, so they can filter early. The
  // verdict filter applies to the latest check only (after grouping).
  const recordMatch = {};
  if (provider) recordMatch['threatIntel.provider'] = provider;
  if (indicatorType) recordMatch['threatIntel.indicatorType'] = indicatorType;
  if (q) recordMatch['threatIntel.indicator'] = { $regex: escapeRegex(q), $options: 'i' };

  const [out] = await Investigation.aggregate([
    { $match: { userId, 'threatIntel.0': { $exists: true } } },
    { $project: { threatIntel: 1, createdAt: 1 } },
    { $unwind: '$threatIntel' },
    // Cache hits stored before P6-1 carry the shared cache's checkedAt (another user's lookup time):
    // use the investigation's own creation time for them.
    {
      $set: {
        'threatIntel.checkedAt': { $cond: [{ $eq: ['$threatIntel.cached', true] }, '$createdAt', '$threatIntel.checkedAt'] }
      }
    },
    ...(Object.keys(recordMatch).length ? [{ $match: recordMatch }] : []),
    { $sort: { 'threatIntel.checkedAt': -1 } },
    {
      $group: {
        _id: { provider: '$threatIntel.provider', indicatorType: '$threatIntel.indicatorType', indicator: '$threatIntel.indicator' },
        record: { $first: '$threatIntel' },
        investigationIds: { $addToSet: '$_id' }
      }
    },
    ...(verdict ? [{ $match: { 'record.verdict': verdict } }] : []),
    { $sort: { 'record.checkedAt': -1, '_id.indicator': 1, '_id.provider': 1 } },
    {
      $facet: {
        items: [{ $skip: (page - 1) * limit }, { $limit: limit }],
        total: [{ $count: 'n' }]
      }
    }
  ]).option({ maxTimeMS: 5000 });

  const items = (out?.items ?? []).map(({ record: r, investigationIds }) => ({
    provider: r.provider,
    indicator: r.indicator,
    indicatorType: r.indicatorType,
    status: r.status,
    verdict: r.verdict,
    stats: r.stats ?? {},
    checkedAt: r.checkedAt,
    // No `cached`: the TI cache is global, so it would tell this user that
    // someone else looked the indicator up shortly before.
    investigationIds: investigationIds.map(String).sort()
  }));
  res.json({ items, page, limit, total: out?.total?.[0]?.n ?? 0 });
}

/**
 * Lookup result DTO. The cache is shared by all users, so neither `cached` nor
 * the cache entry's original checkedAt is returned (either would reveal that
 * someone else looked the indicator up within the last 6 h). checkedAt is the
 * time of this answer; provider data can be up to cacheTtlHours old
 * (GET /threat-intel/status).
 */
const toLookupResult = (r, answeredAt) => ({
  provider: r.provider,
  indicator: r.indicator,
  indicatorType: r.indicatorType,
  status: r.status,
  verdict: r.verdict,
  stats: r.stats ?? {},
  checkedAt: answeredAt
});

/** POST /threat-intel/lookup — on-demand lookup; private IPs and unusable input → 400. */
export async function lookup(req, res) {
  const { indicator, indicatorType, providers } = req.valid.body;
  let results;
  try {
    results = await lookupIndicator({ indicator, indicatorType, providers, userId: req.user.id });
  } catch (err) {
    if (err instanceof IndicatorRejectedError) {
      throw badRequest(REJECT_MESSAGES[err.reason] ?? 'The indicator is not valid for this type', [
        { path: 'body.indicator', message: err.reason }
      ]);
    }
    throw err;
  }
  const answeredAt = new Date();
  res.json({ results: results.map((r) => toLookupResult(r, answeredAt)) });
}

/** GET /threat-intel/status — configured flags only, never key values. */
export async function status(_req, res) {
  res.json(await getProviderStatus());
}
