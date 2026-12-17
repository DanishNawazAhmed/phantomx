// Module G HTTP: cross-investigation IOC list and export (architecture-and-contracts.md §4.3).
// Every query is scoped to req.user.id; another user's investigationId simply matches nothing.
import mongoose from 'mongoose';
import { Ioc } from '../models/Ioc.js';
import { toCsv, defangEvidence } from '../services/ioc/exportCsv.js';
import { defang } from '../services/ioc/defang.js';
import { stripBidi } from '../utils/bidi.js';

/** Upper bound on exported rows, so one request stays inside the serverless time and memory budget. */
export const EXPORT_MAX_ROWS = 5000;

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function buildFilter(userId, { type, reputationStatus, q, investigationId }) {
  const filter = { userId };
  if (type) filter.type = type;
  if (reputationStatus) filter.reputationStatus = reputationStatus;
  if (investigationId) filter.investigationId = investigationId;
  if (q) {
    // sanitizeFilter is on: operators built here must be marked trusted. User text is regex-escaped.
    const rx = mongoose.trusted({ $regex: escapeRegex(q), $options: 'i' });
    filter.$or = [{ value: rx }, { defangedValue: rx }, { evidence: rx }];
  }
  return filter;
}

const SORT = { createdAt: -1, _id: -1 };

/** Public IOC shape: no userId. Bidi controls are stripped (also from rows stored before Phase 8). */
function toItem(doc) {
  return {
    id: String(doc._id),
    investigationId: String(doc.investigationId),
    value: stripBidi(doc.value),
    defangedValue: stripBidi(doc.defangedValue ?? null),
    type: doc.type,
    sourceLocation: doc.sourceLocation ?? null,
    reputationStatus: doc.reputationStatus,
    confidence: doc.confidence ?? null,
    evidence: stripBidi(doc.evidence ?? null),
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt
  };
}

/** GET /api/iocs */
export async function listIocs(req, res) {
  const { page, limit, ...rest } = req.valid.query;
  const filter = buildFilter(req.user.id, rest);
  const [docs, total] = await Promise.all([
    Ioc.find(filter).sort(SORT).skip((page - 1) * limit).limit(limit).lean(),
    Ioc.countDocuments(filter)
  ]);
  res.json({ items: docs.map(toItem), page, limit, total });
}

const stamp = (d) => d.toISOString().slice(0, 10).replace(/-/g, '');

/** GET /api/iocs/export?format=json|csv&defanged=true|false (defanged is the default). */
export async function exportIocs(req, res) {
  const { format, defanged, ...rest } = req.valid.query;
  const filter = buildFilter(req.user.id, rest);
  const docs = await Ioc.find(filter).sort(SORT).limit(EXPORT_MAX_ROWS + 1).lean();
  const truncated = docs.length > EXPORT_MAX_ROWS;
  const rows = truncated ? docs.slice(0, EXPORT_MAX_ROWS) : docs;
  const now = new Date();
  const filename = `phantomx-iocs-${stamp(now)}.${format}`;

  res.set({
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Cache-Control': 'no-store',
    'X-PhantomX-Export-Truncated': String(truncated)
  });

  if (format === 'csv') {
    res.type('text/csv; charset=utf-8').send(toCsv(rows, { defanged }));
    return;
  }

  const items = rows.map((doc) => {
    const item = toItem(doc);
    const value = defanged ? (item.defangedValue || defang(String(item.value), doc.type)) : item.value;
    delete item.defangedValue;
    return { ...item, value: stripBidi(value), evidence: defanged ? stripBidi(defangEvidence(doc)) : item.evidence };
  });
  res
    .type('application/json; charset=utf-8')
    .send(JSON.stringify({ exportedAt: now.toISOString(), defanged, count: items.length, truncated, items }, null, 2));
}
