/**
 * Module I: AI SOC assistant chat (architecture-and-contracts.md §4.5, docs/phase5/interfaces.md).
 * Every query is scoped to req.user.id; another user's investigation is a 404 and nothing is
 * stored or sent to Gemini for it.
 */
import { Investigation } from '../models/Investigation.js';
import { Ioc } from '../models/Ioc.js';
import { AssistantMessage } from '../models/AssistantMessage.js';
import { notFound } from '../utils/httpError.js';
import { answerQuestion, HISTORY_LIMIT } from '../services/ai/assistant.js';

export const MESSAGES_LIMIT = 200;

// Tests inject { client, env, timeoutMs } here; production passes {} (real env and client).
let assistantDeps = {};
export function setAssistantDepsForTests(deps) {
  assistantDeps = deps ?? {};
}

function toDto(m) {
  return { id: String(m._id), role: m.role, content: m.content, status: m.status ?? 'ok', createdAt: m.createdAt };
}

async function requireOwnedInvestigation(req, { lean = false } = {}) {
  const q = Investigation.findOne({ _id: req.valid.params.investigationId, userId: req.user.id });
  const inv = lean ? await q.lean() : await q.select('_id');
  if (!inv) throw notFound('Investigation not found');
  return inv;
}

/** GET /api/assistant/:investigationId/messages: the latest 200 turns, oldest first. */
export async function listMessages(req, res) {
  const inv = await requireOwnedInvestigation(req);
  const docs = await AssistantMessage.find({ investigationId: inv._id, userId: req.user.id })
    .sort({ createdAt: -1, _id: -1 })
    .limit(MESSAGES_LIMIT)
    .lean();
  res.json({ messages: docs.reverse().map(toDto) });
}

/** POST /api/assistant/:investigationId/messages { message } */
export async function postMessage(req, res) {
  const inv = await requireOwnedInvestigation(req, { lean: true });
  const owned = { investigationId: inv._id, userId: req.user.id };
  const [iocs, recent] = await Promise.all([
    Ioc.find(owned).sort({ type: 1, createdAt: 1 }).limit(500).lean(),
    AssistantMessage.find(owned).sort({ createdAt: -1, _id: -1 }).limit(HISTORY_LIMIT).lean()
  ]);
  const question = req.valid.body.message;

  const userMessage = await AssistantMessage.create({ ...owned, role: 'user', content: question, status: 'ok' });
  const answer = await answerQuestion({ investigation: { ...inv, iocs }, history: recent.reverse(), question }, assistantDeps);
  const assistantMessage = await AssistantMessage.create({
    ...owned,
    role: 'assistant',
    content: answer.content,
    status: answer.status,
    ...(answer.reason ? { reason: answer.reason } : {})
  });
  res.status(201).json({ userMessage: toDto(userMessage), assistantMessage: toDto(assistantMessage) });
}

/** DELETE /api/assistant/:investigationId/messages: clears this investigation's chat. */
export async function clearMessages(req, res) {
  const inv = await requireOwnedInvestigation(req);
  await AssistantMessage.deleteMany({ investigationId: inv._id, userId: req.user.id });
  res.status(204).end();
}
