import mongoose from 'mongoose';
import { applyToJSON } from './plugins.js';

const { Schema } = mongoose;
const AUTH_ENUM = ['pass', 'fail', 'softfail', 'neutral', 'none', 'unknown'];
export const RISK_LEVELS = ['low', 'moderate', 'high', 'critical'];
export const FEEDBACK_LABELS = ['confirmed_phishing', 'false_positive', 'legitimate', 'needs_investigation'];
export const INVESTIGATION_STATUSES = ['processing', 'completed', 'partial', 'failed'];

const opts = { _id: false };
const nameAddr = new Schema({ name: String, address: String, domain: String }, opts);

const emailSchema = new Schema(
  {
    subject: String,
    messageId: String,
    date: Date,
    from: nameAddr,
    to: [new Schema({ name: String, address: String }, opts)],
    replyTo: nameAddr,
    returnPath: new Schema({ address: String, domain: String }, opts),
    textBody: { type: String, maxlength: 200000 },
    htmlBody: { type: String, maxlength: 500000 }, // raw; only ever rendered after DOMPurify in a sandboxed iframe
    urls: [new Schema({ href: String, displayText: String, domain: String, mismatch: Boolean, source: String }, opts)],
    // hadBidiOverride (Phase 8 A8): the original file name carried a bidi control (stripped before storing).
    attachments: [new Schema({ filename: String, contentType: String, size: Number, sha256: String, hadBidiOverride: Boolean }, opts)],
    sizeBytes: Number
  },
  opts
);

const authResultsSchema = new Schema(
  {
    spf: new Schema({ result: { type: String, enum: AUTH_ENUM }, domain: String, evidence: String }, opts),
    dkim: [new Schema({ result: { type: String, enum: AUTH_ENUM }, domain: String, selector: String, evidence: String }, opts)],
    dmarc: new Schema({ result: { type: String, enum: AUTH_ENUM }, policy: String, evidence: String }, opts),
    alignment: new Schema({ returnPathAligned: Boolean, dkimAligned: Boolean, replyToAligned: Boolean }, opts),
    disclaimer: { type: String, default: 'Header-Observed (Unverified Independently)' }
  },
  opts
);

const investigationSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    incidentId: { type: String, required: true, unique: true },
    source: { type: String, enum: ['upload', 'paste', 'mailbox'], required: true },
    status: { type: String, enum: INVESTIGATION_STATUSES, default: 'processing' },
    failureReason: String,
    externalLookupConsent: { type: Boolean, required: true },
    parseStatus: { type: String, enum: ['complete', 'partial'] },
    parseWarnings: [String],
    email: emailSchema,
    headers: {
      raw: [new Schema({ key: String, value: String }, opts)],
      receivedHops: [new Schema({ index: Number, from: String, by: String, ip: String, date: Date, raw: String }, opts)]
    },
    authResults: authResultsSchema,
    detections: [
      new Schema(
        { ruleId: String, name: String, category: String, severity: String, weight: Number, evidence: Schema.Types.Mixed, description: String },
        opts
      )
    ],
    threatIntel: [
      new Schema(
        {
          provider: String,
          indicator: String,
          indicatorType: String,
          status: String,
          verdict: String,
          stats: Schema.Types.Mixed,
          checkedAt: Date,
          cached: Boolean
        },
        opts
      )
    ],
    tiBudget: {
      virusTotalUsed: { type: Number, default: 0 },
      urlhausUsed: { type: Number, default: 0 },
      abuseIpdbUsed: { type: Number, default: 0 },
      skipped: [new Schema({ indicator: String, reason: String }, opts)]
    },
    mitreMappings: [
      new Schema(
        {
          techniqueId: String,
          name: String,
          tactic: String,
          confidence: { type: String, enum: ['low', 'medium', 'high'] },
          supportingEvidence: [String],
          explanation: String
        },
        opts
      )
    ],
    riskScore: { type: Number, min: 0, max: 100, default: 0 },
    riskLevel: { type: String, enum: RISK_LEVELS, default: 'low', index: true },
    scoreBreakdown: [
      new Schema(
        {
          factorId: String,
          category: String,
          source: { type: String, enum: ['rule', 'auth', 'threatIntel', 'ai'] },
          label: String,
          pointsRaw: Number,
          pointsApplied: Number,
          capApplied: Boolean,
          justification: String
        },
        opts
      )
    ],
    aiAnalysis: {
      status: { type: String, enum: ['completed', 'unavailable', 'unconfigured', 'skipped_no_consent'] },
      reason: String,
      model: String,
      result: Schema.Types.Mixed, // Zod-validated Gemini JSON (services/ai/analysisSchema.js)
      unverifiedIocsDropped: [String],
      confidenceModifier: { type: Number, min: -10, max: 10, default: 0 }
    },
    feedback: {
      label: { type: String, enum: FEEDBACK_LABELS },
      notes: { type: String, maxlength: 4000 },
      labeledAt: Date
    }
  },
  { timestamps: true }
);

investigationSchema.index({ userId: 1, createdAt: -1 });
investigationSchema.index({ userId: 1, riskLevel: 1 });
investigationSchema.index({ userId: 1, 'feedback.label': 1 });

applyToJSON(investigationSchema);

export const Investigation = mongoose.models.Investigation || mongoose.model('Investigation', investigationSchema);
