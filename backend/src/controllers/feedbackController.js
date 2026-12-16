import { Investigation } from '../models/Investigation.js';
import { notFound } from '../utils/httpError.js';
import { logger } from '../utils/logger.js';

/**
 * PUT /api/investigations/:id/feedback (Module K). Owner only; other users get 404.
 * Replaces the analyst label and notes. No model retraining happens from feedback.
 */
export async function putFeedback(req, res) {
  const { label, notes } = req.valid.body;
  const feedback = { label, labeledAt: new Date() };
  if (notes) feedback.notes = notes;

  const doc = await Investigation.findOneAndUpdate(
    { _id: req.valid.params.id, userId: req.user.id },
    { $set: { feedback } },
    { returnDocument: 'after', projection: { feedback: 1 } }
  ).lean();
  if (!doc) throw notFound('Investigation not found');

  logger.info('investigation feedback set', { userId: req.user.id, investigationId: req.valid.params.id, label });
  res.json({ feedback: { label: doc.feedback.label, notes: doc.feedback.notes ?? null, labeledAt: doc.feedback.labeledAt } });
}
