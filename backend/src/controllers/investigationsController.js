import mongoose from 'mongoose';
import { getEnv } from '../config/env.js';
import { parseEmail } from '../services/email/parseEmail.js';
import { buildPreview } from '../services/email/safePreview.js';
import { Investigation } from '../models/Investigation.js';
import { Ioc } from '../models/Ioc.js';
import { User } from '../models/User.js';
import { IncidentReport } from '../models/IncidentReport.js';
import { AssistantMessage } from '../models/AssistantMessage.js';
import { TriagedMessage } from '../models/TriagedMessage.js';
import { newIncidentId } from '../utils/incidentId.js';
import { HttpError, badRequest, notFound } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';
import { SORTS } from '../validators/investigations.js';
import { sweepStaleInvestigations } from '../services/pipeline/staleSweep.js';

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
  // The TI cache is global: `cached` would tell a user that someone else checked the indicator recently.
  // Records stored before P6-1 may still carry the cache entry's checkedAt (another user's lookup time):
  // for cache hits show the investigation's own creation time instead.
  if (Array.isArray(out.threatIntel)) {
    out.threatIntel = out.threatIntel.map(({ cached, ...rest }) => (cached === true ? { ...rest, checkedAt: out.createdAt ?? null } : rest));
  }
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
  throw new HttpError(500, 'INTERNAL', 'Could not allocate an incident id'); // QA-4: one generic 500 code
}

/** POST /api/investigations: full pipeline (A→D), persisted. Saves `processing` first (decision D10). */
export async function createInvestigation(req, res) {
  const body = req.valid.body;
  const input = req.file ? req.file.buffer : body.rawEmail;
  if (input === undefined) throw badRequest('Provide an .eml file or rawEmail', [{ path: 'body.rawEmail', message: 'Required when no file is uploaded' }]);
  const { dto } = await runAndPersistInvestigation({
    userId: req.user.id,
    input,
    consent: body.externalLookupConsent,
    source: req.file ? 'upload' : 'paste'
  });
  res.status(201).json({ investigation: dto });
}

/**
 * Shared by POST /investigations and Phase 7 Deep Investigate (mailboxController): run the pipeline
 * and persist it. Returns `{ doc, dto }`. Throws HttpError 4xx for invalid input, 500 otherwise.
 */
export async function runAndPersistInvestigation({ userId, input, consent, source }) {
  const user = await User.findById(userId).lean();
  const settings = user?.settings?.scoring ?? undefined;

  const doc = await createWithUniqueIncidentId({ userId, source, status: 'processing', externalLookupConsent: consent });

  let result;
  try {
    const runInvestigation = await getPipeline();
    result = await runInvestigation({ input, consent, settings, maxBytes: getEnv().MAX_EML_BYTES, source, userId: String(userId) });
  } catch (err) {
    if (err instanceof HttpError && err.status < 500) {
      // Invalid input (empty, binary, oversize): nothing worth keeping.
      await Investigation.deleteOne({ _id: doc._id });
      throw err;
    }
    await markFailed(doc._id, 'pipeline_error', err);
    throw new HttpError(500, 'INVESTIGATION_FAILED', 'The investigation could not be completed');
  }

  try {
    const iocs = await persistResult(doc, result, userId);
    return { doc, dto: toDto(doc, iocs) };
  } catch (err) {
    // A validation or write error after the pipeline must not leave the record stuck in `processing`
    // or half-written. Partial IOCs are removed; the record stays as `failed` for the analyst to see.
    await Ioc.deleteMany({ investigationId: doc._id, userId }).catch(() => {});
    await markFailed(doc._id, 'persist_error', err);
    throw new HttpError(500, 'INVESTIGATION_FAILED', 'The investigation could not be completed');
  }
}

/**
 * Marks an investigation failed. Logs only the error name and code: Mongoose validation messages
 * can quote field values (email content), which must not reach the logs.
 */
async function markFailed(id, reason, err) {
  await Investigation.updateOne({ _id: id }, { $set: { status: 'failed', failureReason: reason } }).catch(() => {});
  logger.error('investigation failed', { investigationId: String(id), reason, errorName: err?.name, errorCode: err?.code });
}

async function persistResult(doc, result, userId) {
  const data = { ...result.investigation };
  delete data.userId;
  delete data.incidentId;
  delete data.feedback;
  delete data._id;
  delete data.failureReason;
  doc.set(data);
  // Review F3: the stale sweep may have marked this record failed/timeout in the database while the
  // pipeline was still running. The finished result wins, so failureReason is removed explicitly
  // (it is unset in memory, so without markModified the save would leave the database value).
  if (doc.status !== 'failed') {
    doc.set('failureReason', undefined);
    doc.markModified('failureReason');
  }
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
  return iocRows.length ? Ioc.insertMany(iocRows, { ordered: false }) : [];
}

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** GET /api/investigations: paged summaries of the caller's investigations. */
export async function listInvestigations(req, res) {
  const { page, limit, riskLevel, feedbackLabel, status, q, sort } = req.valid.query;
  await sweepStaleInvestigations(req.user.id); // Phase 8 A1: stuck `processing` → failed/timeout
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
  await sweepStaleInvestigations(req.user.id); // Phase 8 A1
  const dto = await loadInvestigationDto(req.user.id, req.valid.params.id);
  if (!dto) throw notFound('Investigation not found');
  res.json({ investigation: dto });
}

/** The owner's InvestigationDTO, or null (also used by mailbox Deep Investigate for already-linked rows). */
export async function loadInvestigationDto(userId, id) {
  const doc = await Investigation.findOne({ _id: id, userId });
  if (!doc) return null;
  const iocs = await Ioc.find({ investigationId: doc._id, userId }).sort({ type: 1, createdAt: 1 });
  return toDto(doc, iocs);
}

/**
 * DELETE /api/investigations/:id (owner only). Removes its IOCs, incident reports and assistant
 * messages (Phase 5) and unlinks the user's triaged mailbox messages (Phase 7).
 */
export async function deleteInvestigation(req, res) {
  const { deletedCount } = await Investigation.deleteOne({ _id: req.valid.params.id, userId: req.user.id });
  if (!deletedCount) throw notFound('Investigation not found');
  const owned = { investigationId: req.valid.params.id, userId: req.user.id };
  await Promise.all([
    Ioc.deleteMany(owned),
    IncidentReport.deleteMany(owned),
    AssistantMessage.deleteMany(owned),
    TriagedMessage.updateMany({ userId: req.user.id, linkedInvestigationId: req.valid.params.id }, { $set: { linkedInvestigationId: null } })
  ]);
  logger.info('investigation deleted', { userId: req.user.id, investigationId: req.valid.params.id });
  res.status(204).end();
}
