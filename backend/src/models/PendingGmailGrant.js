import mongoose from 'mongoose';

const { Schema } = mongoose;

export const PENDING_GRANT_TTL_MS = 10 * 60 * 1000;

// docs/phase7/interfaces.md §2b (security review H1). The Gmail callback parks the new grant here
// instead of connecting it; the signed-in user must confirm it with a Bearer request. Only the
// SHA-256 of the pendingId is stored. Credentials: AES-256-GCM with AAD `pending:${userId}:${rowId}`.
const encryptedSchema = new Schema(
  { iv: String, authTag: String, ciphertext: String, keyVersion: { type: Number, default: 1 } },
  { _id: false }
);

const pendingGmailGrantSchema = new Schema({
  userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  pendingIdHash: { type: String, required: true, unique: true },
  emailAddress: { type: String, maxlength: 320, default: null },
  encryptedCredentials: { type: encryptedSchema, select: false },
  expiresAt: { type: Date, required: true }
});

pendingGmailGrantSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
pendingGmailGrantSchema.index({ userId: 1 });

pendingGmailGrantSchema.set('toJSON', {
  versionKey: false,
  transform: (_doc, ret) => {
    delete ret.encryptedCredentials;
    delete ret.userId;
    delete ret.pendingIdHash;
    return ret;
  }
});

export const PendingGmailGrant = mongoose.models.PendingGmailGrant || mongoose.model('PendingGmailGrant', pendingGmailGrantSchema);
