import mongoose from 'mongoose';
import { Investigation } from '../models/Investigation.js';
import { Ioc } from '../models/Ioc.js';
import { defangEvidence } from '../services/ioc/exportCsv.js';
import { computeTotals, riskDistribution, dailySeries, windowStart } from '../services/metrics/computeMetrics.js';
import { sweepStaleInvestigations } from '../services/pipeline/staleSweep.js';

const SCORED = ['completed', 'partial'];

function summary(d, iocCount) {
  return {
    id: String(d._id),
    incidentId: d.incidentId,
    createdAt: d.createdAt,
    source: d.source,
    subject: d.email?.subject ?? null,
    fromAddress: d.email?.from?.address ?? null,
    riskScore: d.riskScore,
    riskLevel: d.riskLevel,
    feedbackLabel: d.feedback?.label ?? null,
    iocCount,
    status: d.status
  };
}

/**
 * GET /api/metrics/dashboard?days=30 (Module K). Every aggregation starts with $match { userId }.
 * Totals, rates, distribution, average and daily counts cover scored investigations created in the
 * window; the recent lists show the caller's latest items regardless of the window.
 */
export async function dashboard(req, res) {
  const { days } = req.valid.query;
  await sweepStaleInvestigations(req.user.id); // Phase 8 A1: stuck `processing` → failed/timeout
  const userId = new mongoose.Types.ObjectId(req.user.id);
  const now = new Date();
  const since = windowStart(days, now);

  const [agg] = await Investigation.aggregate([
    { $match: { userId, status: { $in: SCORED }, createdAt: { $gte: since } } },
    {
      $facet: {
        cells: [{ $group: { _id: { riskLevel: '$riskLevel', label: { $ifNull: ['$feedback.label', null] } }, count: { $sum: 1 } } }],
        levels: [{ $group: { _id: '$riskLevel', count: { $sum: 1 } } }],
        avg: [{ $group: { _id: null, avg: { $avg: '$riskScore' } } }],
        daily: [
          { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt', timezone: 'UTC' } }, count: { $sum: 1 } } }
        ]
      }
    }
  ]).option({ maxTimeMS: 5000 });

  const { totals, precision, detectionRate } = computeTotals(
    (agg?.cells ?? []).map((c) => ({ riskLevel: c._id.riskLevel, label: c._id.label, count: c.count }))
  );
  const avg = agg?.avg?.[0]?.avg;

  const [recentDocs, recentIocDocs] = await Promise.all([
    Investigation.find({ userId })
      .select('incidentId createdAt source status riskScore riskLevel email.subject email.from.address feedback.label')
      .sort({ createdAt: -1 })
      .limit(5)
      .lean(),
    Ioc.find({ userId }).sort({ createdAt: -1, _id: -1 }).limit(8)
  ]);
  const ids = recentDocs.map((d) => d._id);
  const counts = ids.length
    ? await Ioc.aggregate([{ $match: { userId, investigationId: { $in: ids } } }, { $group: { _id: '$investigationId', n: { $sum: 1 } } }])
    : [];
  const countMap = new Map(counts.map((c) => [String(c._id), c.n]));

  res.json({
    days,
    totals,
    precision,
    detectionRate,
    averageRiskScore: Number.isFinite(avg) ? Math.round(avg * 10) / 10 : null,
    riskDistribution: riskDistribution((agg?.levels ?? []).map((l) => ({ riskLevel: l._id, count: l.count }))),
    dailyCounts: dailySeries((agg?.daily ?? []).map((d) => ({ date: d._id, count: d.count })), days, now),
    recentInvestigations: recentDocs.map((d) => summary(d, countMap.get(String(d._id)) ?? 0)),
    recentIocs: recentIocDocs.map((i) => {
      // Raw indicators are not returned here: only the defanged form, so a dashboard click cannot reach a live URL.
      const j = i.toJSON();
      delete j.userId;
      delete j.value;
      // Evidence is free text that can quote the raw URL ("Host of URL https://..."): defang it too.
      j.evidence = defangEvidence(i);
      return j;
    })
  });
}
