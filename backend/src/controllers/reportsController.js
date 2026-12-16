/**
 * Module J: incident reports (architecture-and-contracts.md §4.6, docs/phase5/interfaces.md).
 * Every query is scoped to req.user.id; another user's report or investigation is a 404.
 */
import { Investigation } from '../models/Investigation.js';
import { Ioc } from '../models/Ioc.js';
import { IncidentReport } from '../models/IncidentReport.js';
import { notFound } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';
import { buildReport } from '../services/reports/buildReport.js';
import { renderPdf, reportFilename } from '../services/reports/renderPdf.js';

/** IncidentReport DTO: everything except userId. */
function toDto(doc) {
  const out = typeof doc.toJSON === 'function' ? doc.toJSON() : { ...doc };
  delete out.userId;
  return out;
}

async function findOwnedReport(req) {
  const doc = await IncidentReport.findOne({ _id: req.valid.params.id, userId: req.user.id });
  if (!doc) throw notFound('Report not found');
  return doc;
}

async function upsertReport(userId, investigationId, fields) {
  const filter = { userId, investigationId };
  const opts = { upsert: true, returnDocument: 'after', runValidators: true, setDefaultsOnInsert: true };
  try {
    return await IncidentReport.findOneAndUpdate(filter, { $set: fields }, opts);
  } catch (err) {
    // Two concurrent first-time POSTs race on the unique index: the loser updates the winner's row.
    if (err?.code !== 11000) throw err;
    return IncidentReport.findOneAndUpdate(filter, { $set: fields }, { ...opts, upsert: false });
  }
}

/** POST /api/reports { investigationId }: builds (or rebuilds) the report for one investigation. */
export async function createReport(req, res) {
  const { investigationId } = req.valid.body;
  const inv = await Investigation.findOne({ _id: investigationId, userId: req.user.id }).lean();
  if (!inv) throw notFound('Investigation not found');
  const iocs = await Ioc.find({ investigationId: inv._id, userId: req.user.id }).sort({ type: 1, createdAt: 1 }).lean();

  const generatedAt = new Date();
  const report = buildReport({ investigation: { ...inv, iocs }, generatedAt });
  const doc = await upsertReport(req.user.id, inv._id, {
    incidentId: inv.incidentId,
    riskLevel: inv.riskLevel ?? 'low',
    generatedAt,
    report
  });
  logger.info('incident report generated', { investigationId: String(inv._id) });
  res.status(201).json({ report: toDto(doc) });
}

/** GET /api/reports: newest first, paged. */
export async function listReports(req, res) {
  const { page, limit } = req.valid.query;
  const filter = { userId: req.user.id };
  const [docs, total] = await Promise.all([
    IncidentReport.find(filter)
      .select('incidentId investigationId generatedAt riskLevel')
      .sort({ generatedAt: -1, _id: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .lean(),
    IncidentReport.countDocuments(filter)
  ]);
  const items = docs.map((d) => ({
    id: String(d._id),
    incidentId: d.incidentId,
    investigationId: String(d.investigationId),
    generatedAt: d.generatedAt,
    riskLevel: d.riskLevel ?? null
  }));
  res.json({ items, page, limit, total });
}

/** GET /api/reports/:id */
export async function getReport(req, res) {
  const doc = await findOwnedReport(req);
  res.json({ report: toDto(doc) });
}

/** GET /api/reports/:id/pdf */
export async function getReportPdf(req, res) {
  const doc = await findOwnedReport(req);
  const pdf = await renderPdf(doc.report ?? {});
  res.set({
    'Content-Type': 'application/pdf',
    'Content-Disposition': `attachment; filename="${reportFilename(doc.incidentId, 'pdf')}"`,
    'Content-Length': String(pdf.length),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.status(200).end(pdf);
}

/** GET /api/reports/:id/json: the report body as a download. */
export async function getReportJson(req, res) {
  const doc = await findOwnedReport(req);
  const body = JSON.stringify(doc.report ?? {}, null, 2);
  res.set({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Disposition': `attachment; filename="${reportFilename(doc.incidentId, 'json')}"`,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.status(200).send(body);
}
