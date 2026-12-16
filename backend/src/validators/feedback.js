import { z } from 'zod';
import { FEEDBACK_LABELS } from '../models/Investigation.js';

/** PUT /api/investigations/:id/feedback body (Module K). PUT replaces the feedback: omitted notes are cleared. */
export const feedbackBodySchema = z
  .object({
    label: z.enum(FEEDBACK_LABELS),
    notes: z.string().trim().max(4000).optional()
  })
  .strict();
