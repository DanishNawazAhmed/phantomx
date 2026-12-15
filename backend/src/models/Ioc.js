import mongoose from 'mongoose';
import { applyToJSON } from './plugins.js';

const { Schema } = mongoose;
export const IOC_TYPES = ['url', 'domain', 'ipv4', 'email', 'filename', 'sha256'];
export const IOC_SOURCES = ['header', 'body_text', 'body_html', 'attachment', 'received_hop', 'reply_to', 'return_path', 'from'];
export const REPUTATION_STATUSES = ['malicious', 'suspicious', 'clean', 'unknown', 'not_checked'];

const iocSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    investigationId: { type: Schema.Types.ObjectId, ref: 'Investigation', required: true, index: true },
    value: { type: String, required: true, maxlength: 4096 },
    defangedValue: { type: String, maxlength: 8192 },
    type: { type: String, enum: IOC_TYPES, required: true },
    sourceLocation: { type: String, enum: IOC_SOURCES },
    reputationStatus: { type: String, enum: REPUTATION_STATUSES, default: 'not_checked' },
    confidence: { type: String, enum: ['low', 'medium', 'high'] },
    evidence: { type: String, maxlength: 2000 }
  },
  { timestamps: true }
);

iocSchema.index({ investigationId: 1, type: 1, value: 1 }, { unique: true });
iocSchema.index({ userId: 1, type: 1, value: 1 });

applyToJSON(iocSchema);

export const Ioc = mongoose.models.Ioc || mongoose.model('Ioc', iocSchema);
