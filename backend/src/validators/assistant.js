import { z } from 'zod';
import { QUESTION_MAX } from '../services/ai/assistant.js';

/** /api/assistant/:investigationId/messages */
export const assistantParams = z.object({ investigationId: z.string().regex(/^[a-f0-9]{24}$/i, 'Invalid id') }).strict();

/** POST body: the analyst's question. Whitespace-only questions are rejected. */
export const assistantMessageBodySchema = z
  .object({ message: z.string().trim().min(1).max(QUESTION_MAX) })
  .strict();
