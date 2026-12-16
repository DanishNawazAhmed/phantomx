import mongoose from 'mongoose';

const { Schema } = mongoose;

// architecture-and-contracts.md §3.7. One connection per user.
const encryptedSchema = new Schema(
  { iv: String, authTag: String, ciphertext: String, keyVersion: { type: Number, default: 1 } },
  { _id: false }
);

const mailboxConnectionSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, unique: true },
    provider: { type: String, enum: ['gmail', 'imap'], required: true },
    emailAddress: { type: String, maxlength: 320 },
    // AES-256-GCM, AAD `${userId}:${connectionId}` (services/mailbox/crypto.js). Never loaded by default, never serialised.
    encryptedCredentials: { type: encryptedSchema, select: false },
    imap: { type: new Schema({ host: String, port: Number }, { _id: false }), default: undefined },
    status: { type: String, enum: ['connected', 'reconnect_required', 'error'], default: 'connected' },
    lastError: { type: String, maxlength: 64, default: null },
    lastSyncedAt: { type: Date, default: null }
  },
  { timestamps: true }
);

mailboxConnectionSchema.set('toJSON', {
  versionKey: false,
  transform: (_doc, ret) => {
    delete ret.encryptedCredentials;
    delete ret.userId;
    ret.id = String(ret._id);
    delete ret._id;
    return ret;
  }
});

export const MailboxConnection = mongoose.models.MailboxConnection || mongoose.model('MailboxConnection', mailboxConnectionSchema);
