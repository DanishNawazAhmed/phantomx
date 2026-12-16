// Mailbox credential encryption (threat model T12). AES-256-GCM, random 12-byte IV, 16-byte tag.
// AAD binds every blob to `${userId}:${connectionId}`, so a blob copied to another user's or another
// connection's record does not decrypt. Plaintext credentials never leave this module except to the
// connector that needs them, and are never logged or returned by the API.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { getEnv } from '../../config/env.js';

export const KEY_VERSION = 1;
const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** Typed error: the stored credentials can't be read. Callers turn it into status `error`, never a 500 with details. */
export class MailboxCryptoError extends Error {
  constructor(reason) {
    super('Mailbox credentials could not be decrypted');
    this.name = 'MailboxCryptoError';
    this.reason = reason;
  }
}

function keyFor(version) {
  if (version !== KEY_VERSION) throw new MailboxCryptoError('unknown_key_version');
  const hex = getEnv().MAILBOX_ENCRYPTION_KEY;
  if (!hex) throw new MailboxCryptoError('no_key');
  return Buffer.from(hex, 'hex');
}

const aadFor = (userId, connectionId) => {
  if (!userId || !connectionId) throw new MailboxCryptoError('missing_aad');
  return Buffer.from(`${String(userId)}:${String(connectionId)}`, 'utf8');
};

/**
 * @param {object} secret plain object, e.g. { refreshToken } or { username, appPassword }
 * @returns {{ iv: string, authTag: string, ciphertext: string, keyVersion: number }} base64 fields
 */
export function encryptCredentials(secret, { userId, connectionId }) {
  const key = keyFor(KEY_VERSION);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv(ALGO, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(aadFor(userId, connectionId));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(secret), 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    keyVersion: KEY_VERSION
  };
}

/** Reverses encryptCredentials. Any tampering, wrong AAD, wrong key or bad shape throws MailboxCryptoError. */
export function decryptCredentials(blob, { userId, connectionId }) {
  if (!blob || typeof blob !== 'object' || !blob.iv || !blob.authTag || !blob.ciphertext) throw new MailboxCryptoError('missing');
  const key = keyFor(blob.keyVersion ?? KEY_VERSION);
  const aad = aadFor(userId, connectionId);
  try {
    const iv = Buffer.from(blob.iv, 'base64');
    const tag = Buffer.from(blob.authTag, 'base64');
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new Error('shape');
    const decipher = createDecipheriv(ALGO, key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(Buffer.from(blob.ciphertext, 'base64')), decipher.final()]);
    return JSON.parse(plain.toString('utf8'));
  } catch {
    throw new MailboxCryptoError('decrypt_failed');
  }
}
