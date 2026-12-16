import mongoose from 'mongoose';

const { Schema } = mongoose;
const opts = { _id: false };

// architecture-and-contracts.md §3.8 + docs/phase7/interfaces.md §2. The raw message is never stored:
// Deep Investigate re-fetches it from the mailbox.
const triagedMessageSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    connectionId: { type: Schema.Types.ObjectId, ref: 'MailboxConnection', required: true },
    externalMessageId: { type: String, required: true, maxlength: 128 },
    folder: { type: String, enum: ['INBOX', 'SPAM'], required: true },
    sender: { type: new Schema({ name: String, address: String }, opts), default: () => ({ name: null, address: null }) },
    subject: { type: String, maxlength: 1000, default: null },
    receivedAt: { type: Date, default: null },
    authSummary: { type: new Schema({ spf: String, dkim: String, dmarc: String }, opts), default: () => ({}) },
    localRiskScore: { type: Number, default: null },
    localRiskLevel: { type: String, default: null },
    localDetections: [new Schema({ ruleId: String, name: String, severity: String }, opts)],
    // 'deferred': not analysed in this sync because the per-sync byte budget ran out (Ghost M1).
    // Deep Investigate still works for it (the raw message is re-fetched).
    skippedReason: { type: String, enum: ['too_large', 'parse_failed', 'deferred', null], default: null },
    linkedInvestigationId: { type: Schema.Types.ObjectId, ref: 'Investigation', default: null },
    syncedAt: { type: Date, default: null }
  },
  { timestamps: true }
);

triagedMessageSchema.index({ userId: 1, folder: 1, externalMessageId: 1 }, { unique: true });
triagedMessageSchema.index({ userId: 1, localRiskScore: -1, receivedAt: -1 });

/** Public DTO (interfaces.md §2): no userId, connectionId or credentials. */
export function triagedDto(d) {
  return {
    id: String(d._id),
    externalMessageId: d.externalMessageId,
    folder: d.folder,
    sender: { name: d.sender?.name ?? null, address: d.sender?.address ?? null },
    subject: d.subject ?? null,
    receivedAt: d.receivedAt ?? null,
    authSummary: { spf: d.authSummary?.spf ?? null, dkim: d.authSummary?.dkim ?? null, dmarc: d.authSummary?.dmarc ?? null },
    localRiskScore: d.localRiskScore ?? null,
    localRiskLevel: d.localRiskLevel ?? null,
    localDetections: (d.localDetections ?? []).map((x) => ({ ruleId: x.ruleId, name: x.name, severity: x.severity })),
    skippedReason: d.skippedReason ?? null,
    linkedInvestigationId: d.linkedInvestigationId ? String(d.linkedInvestigationId) : null,
    syncedAt: d.syncedAt ?? null
  };
}

export const TriagedMessage = mongoose.models.TriagedMessage || mongoose.model('TriagedMessage', triagedMessageSchema);
