import mongoose from 'mongoose';
import { applyToJSON } from './plugins.js';

const { Schema } = mongoose;
export const ASSISTANT_ROLES = ['user', 'assistant'];
export const ASSISTANT_STATUSES = ['ok', 'unavailable'];
export const ASSISTANT_CONTENT_MAX = 8000;

/** Module I: one chat turn, scoped to one investigation of one user (architecture-and-contracts.md §3.6). */
const assistantMessageSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    investigationId: { type: Schema.Types.ObjectId, ref: 'Investigation', required: true },
    role: { type: String, enum: ASSISTANT_ROLES, required: true },
    content: { type: String, required: true, maxlength: ASSISTANT_CONTENT_MAX },
    status: { type: String, enum: ASSISTANT_STATUSES, default: 'ok' },
    reason: String // why an assistant turn is 'unavailable' (timeout, rate_limited, no_consent, ...)
  },
  { timestamps: true }
);

assistantMessageSchema.index({ investigationId: 1, createdAt: 1 });

applyToJSON(assistantMessageSchema);

export const AssistantMessage = mongoose.models.AssistantMessage || mongoose.model('AssistantMessage', assistantMessageSchema);
