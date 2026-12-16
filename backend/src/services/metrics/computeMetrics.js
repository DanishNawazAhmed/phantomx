/**
 * Module K: dashboard metric maths (architecture-and-contracts.md §4.7). Pure: the controller
 * aggregates counts in MongoDB and this module turns them into the contract shape.
 *
 * Definitions (only investigations with a score, i.e. status completed or partial):
 *   falsePositives  = label false_positive
 *   falseNegatives  = riskLevel low/moderate AND label confirmed_phishing
 *   precision       = confirmed_phishing among high/critical / high/critical labelled with a verdict
 *                     (confirmed_phishing, false_positive or legitimate; needs_investigation is not a verdict)
 *   detectionRate   = confirmed_phishing scored high/critical / all confirmed_phishing
 * Both rates are null when there is no labelled data. No ML retraining is claimed or performed.
 */
import { RISK_LEVELS } from '../../models/Investigation.js';

export const VERDICT_LABELS = Object.freeze(['confirmed_phishing', 'false_positive', 'legitimate']);
const FLAGGED = new Set(['high', 'critical']);

const ratio = (num, den) => (den > 0 ? Math.round((num / den) * 10000) / 10000 : null);

/**
 * @param {Array<{ riskLevel: string, label: string|null, count: number }>} cells counts per (riskLevel, label)
 */
export function computeTotals(cells) {
  let analyzed = 0;
  const byLabel = { confirmed_phishing: 0, false_positive: 0, legitimate: 0, needs_investigation: 0 };
  let falseNegatives = 0;
  let flaggedConfirmed = 0;
  let flaggedWithVerdict = 0;

  for (const { riskLevel, label, count } of cells) {
    const n = Number(count) || 0;
    analyzed += n;
    if (label && label in byLabel) byLabel[label] += n;
    const flagged = FLAGGED.has(riskLevel);
    if (label === 'confirmed_phishing' && !flagged) falseNegatives += n;
    if (label === 'confirmed_phishing' && flagged) flaggedConfirmed += n;
    if (flagged && VERDICT_LABELS.includes(label)) flaggedWithVerdict += n;
  }

  return {
    totals: {
      analyzed,
      confirmedPhishing: byLabel.confirmed_phishing,
      legitimate: byLabel.legitimate,
      falsePositives: byLabel.false_positive,
      falseNegatives,
      needsInvestigation: byLabel.needs_investigation
    },
    precision: ratio(flaggedConfirmed, flaggedWithVerdict),
    detectionRate: ratio(flaggedConfirmed, byLabel.confirmed_phishing)
  };
}

/** Every risk level, zero-filled, in band order. */
export function riskDistribution(counts) {
  const map = new Map(counts.map((c) => [c.riskLevel, Number(c.count) || 0]));
  return RISK_LEVELS.map((riskLevel) => ({ riskLevel, count: map.get(riskLevel) ?? 0 }));
}

/** UTC day keys (YYYY-MM-DD) from `days - 1` days before `now` up to today, zero-filled. */
export function dailySeries(counts, days, now = new Date()) {
  const map = new Map(counts.map((c) => [c.date, Number(c.count) || 0]));
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const out = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const date = new Date(today - i * 86_400_000).toISOString().slice(0, 10);
    out.push({ date, count: map.get(date) ?? 0 });
  }
  return out;
}

/** Start of the window: midnight UTC, `days - 1` days ago (so `days=1` means today). */
export function windowStart(days, now = new Date()) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()) - (days - 1) * 86_400_000);
}
