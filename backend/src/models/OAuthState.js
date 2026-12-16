import mongoose from 'mongoose';

const { Schema } = mongoose;

export const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

// architecture-and-contracts.md §3.9, threat model T20. Only the SHA-256 of the state is stored;
// the callback consumes it with one atomic find-and-delete (single use).
const oauthStateSchema = new Schema({
  userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  stateHash: { type: String, required: true, unique: true },
  // PKCE (RFC 7636, S256): the verifier stays server-side and is sent only on the code exchange.
  codeVerifier: { type: String, select: false, maxlength: 128 },
  expiresAt: { type: Date, required: true }
});

oauthStateSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const OAuthState = mongoose.models.OAuthState || mongoose.model('OAuthState', oauthStateSchema);
