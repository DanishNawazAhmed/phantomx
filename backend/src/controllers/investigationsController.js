import mongoose from 'mongoose';
import { getEnv } from '../config/env.js';
import { parseEmail } from '../services/email/parseEmail.js';
import { buildPreview } from '../services/email/safePreview.js';
import { Investigation } from '../models/Investigation.js';
import { Ioc } from '../models/Ioc.js';
import { User } from '../models/User.js';
import { newIncidentId } from '../utils/incidentId.js';
import { HttpError, badRequest, notFound } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';
import { SORTS } from '../validators/investigations.js';

/** POST /api/investigations/preview: parse in memory, return a safe preview. Nothing is stored. */
export async function previewInvestigation(req, res) {
  const input = req.file ? req.file.buffer : req.valid.body.rawEmail;
  const parsed = await parseEmail(input, { maxBytes: getEnv().MAX_EML_BYTES });
  res.status(200).json(buildPreview(parsed));
}

// The pipeline is loaded on first use so tests can inject a stub and so a broken optional
// module (TI / AI) never prevents the preview route from loading.
let pipelineImpl = null;
export function setPipelineForTests(fn) {
  pipelineImpl = fn;
}
async function getPipeline() {
  if (!pipelineImpl) ({ runInvestigation: pipelineImpl } = await import('../services/pipeline/runInvestigation.js'));
  return pipelineImpl;
}

const MAX_IOC_VALUE = 4096;

/** Investigation DTO: everything except userId, plus its IOCs. */
function toDto(doc, iocs) {
  const out = doc.toJSON();
  delete out.userId;
  out.iocs = iocs.map((i) => {
    const j = i.toJSON();
    delete j.userId;
    return j;
  });
  return out;
}

async function createWithUniqueIncidentId(fields) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      return await Investigation.create({ ...fields, incidentId: newIncidentId() });
    } catch (err) {
      if (err?.code !== 11000 || !String(err.message).includes('incidentId')) throw err;
    }
  }
  throw new HttpError(500, 'INTERNAL_ERROR', 'Could not allocate an incident id');
}

/** POST /api/investigations: full pipeline (A→D), persisted. Saves `processing` first (decision D10). */
export async function createInvestigation(req, res) {
  const body = req.valid.body;
  const input = req.file ? req.file.buffer : body.rawEmail;
  if (input === undefined) throw badRequest('Provide an .eml file or rawEmail', [{ path: 'body.rawEmail', message: 'Required when no file is uploaded' }]);
  const consent = body.externalLookupConsent;
  const source = req.file ? 'upload' : 'paste';
  const userId = req.user.id;

  const user = await User.findById(userId).lean();
  const settings = user?.settings?.scoring ?? undefined;

  const doc = await createWithUniqueIncidentId({ userId, source, status: 'processing', externalLookupConsent: consent });

  let result;
  try {
    const runInvestigation = await getPipeline();
    result = await runInvestigation({ input, consent, settings, maxBytes: getEnv().MAX_EML_BYTES, source });
  } catch (err) {
    if (err instanceof HttpError && err.status < 500) {
      // Invalid input (empty, binary, oversize): nothing worth keeping.
      await Investigation.deleteOne({ _id: doc._id });
      throw err;
    }
    await Investigation.updateOne({ _id: doc._id }, { $set: { status: 'failed', failureReason: 'pipeline_error' } });
    logger.error('investigation pipeline failed', { investigationId: String(doc._id), error: err?.message });
    throw new HttpError(500, 'INVESTIGATION_FAILED', 'The investigation could not be completed');
  }

  const data = { ...result.investigation };
  delete data.userId;
  delete data.incidentId;
  delete data.feedback;
  delete data._id;
  doc.set(data);
  await doc.save();

  const seen = new Set();
  const iocRows = [];
  for (const c of result.iocs ?? []) {
    if (!c?.value || String(c.value).length > MAX_IOC_VALUE) continue;
    const key = `${c.type}\u0000${c.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    iocRows.push({
      userId,
      investigationId: doc._id,
      value: c.value,
      defangedValue: c.defangedValue,
      type: c.type,
      sourceLocation: c.sourceLocation,
      reputationStatus: c.reputationStatus ?? 'not_checked',
      confidence: c.confidence,
      evidence: typeof c.evidence === 'string' ? c.evidence.slice(0, 2000) : undefined
    });
  }
  const iocs = iocRows.length ? await Ioc.insertMany(iocRows, { ordered: false }) : [];

  res.status(201).json({ investigation: toDto(doc, iocs) });
}

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** GET /api/investigations: paged summaries of the caller's investigations. */
export async function listInvestigations(req, res) {
  const { page, limit, riskLevel, feedbackLabel, status, q, sort } = req.valid.query;
  const filter = { userId: req.user.id };
  if (riskLevel) filter.riskLevel = riskLevel;
  if (status) filter.status = status;
  if (feedbackLabel === 'unlabeled') filter['feedback.label'] = mongoose.trusted({ $exists: false });
  else if (feedbackLabel) filter['feedback.label'] = feedbackLabel;
  if (q) {
    const rx = mongoose.trusted({ $regex: escapeRegex(q), $options: 'i' });
    filter.$or = [{ 'email.subject': rx }, { 'email.from.address': rx }, { incidentId: rx }];
  }

  const [docs, total] = await Promise.all([
    Investigation.find(filter)
      .select('incidentId createdAt source status riskScore riskLevel email.subject email.from.address feedback.label')
      .sort(SORTS[sort])
      .skip((page - 1) * limit)
      .limit(limit)
      .lean(),
    Investigation.countDocuments(filter)
  ]);

  const ids = docs.map((d) => d._id);
  const counts = ids.length
    ? await Ioc.aggregate([{ $match: { investigationId: { $in: ids } } }, { $group: { _id: '$investigationId', n: { $sum: 1 } } }])
    : [];
  const countMap = new Map(counts.map((c) => [String(c._id), c.n]));

  const items = docs.map((d) => ({
    id: String(d._id),
    incidentId: d.incidentId,
    createdAt: d.createdAt,
    source: d.source,
    subject: d.email?.subject ?? null,
    fromAddress: d.email?.from?.address ?? null,
    riskScore: d.riskScore,
    riskLevel: d.riskLevel,
    feedbackLabel: d.feedback?.label ?? null,
    iocCount: countMap.get(String(d._id)) ?? 0,
    status: d.status
  }));
  res.json({ items, page, limit, total });
}

/** GET /api/investigations/:id (owner only; others get 404). */
export async function getInvestigation(req, res) {
  const doc = await Investigation.findOne({ _id: req.valid.params.id, userId: req.user.id });
  if (!doc) throw notFound('Investigation not found');
  const iocs = await Ioc.find({ investigationId: doc._id, userId: req.user.id }).sort({ type: 1, createdAt: 1 });
  res.json({ investigation: toDto(doc, iocs) });
}

/**
 * DELETE /api/investigations/:id (owner only). Removes its IOCs; reports, assistant messages and
 * mailbox links are cleaned up here as those modules land (Phases 5 and 7).
 */
export async function deleteInvestigation(req, res) {
  const { deletedCount } = await Investigation.deleteOne({ _id: req.valid.params.id, userId: req.user.id });
  if (!deletedCount) throw notFound('Investigation not found');
  await Ioc.deleteMany({ investigationId: req.valid.params.id, userId: req.user.id });
  res.status(204).end();
}
