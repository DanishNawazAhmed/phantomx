import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { encryptCredentials, decryptCredentials, MailboxCryptoError, KEY_VERSION } from '../../../src/services/mailbox/crypto.js';
import { resetEnvCache } from '../../../src/config/env.js';
import { enableMailboxEnv, resetMailboxEnv, FAKE_APP_PASSWORD } from '../../helpers/mailboxFakes.js';

const ids = { userId: '64b000000000000000000001', connectionId: '64b0000000000000000000aa' };
const secret = { username: 'riley@example.com', appPassword: FAKE_APP_PASSWORD };

const flip = (b64) => {
  const buf = Buffer.from(b64, 'base64');
  buf[0] ^= 0x01;
  return buf.toString('base64');
};

beforeEach(() => enableMailboxEnv());
afterEach(resetMailboxEnv);

describe('mailbox crypto (AES-256-GCM, T12)', () => {
  it('round-trips and stores { iv, authTag, ciphertext, keyVersion: 1 } without the plaintext', () => {
    const blob = encryptCredentials(secret, ids);
    expect(Object.keys(blob).sort()).toEqual(['authTag', 'ciphertext', 'iv', 'keyVersion']);
    expect(blob.keyVersion).toBe(KEY_VERSION);
    expect(Buffer.from(blob.iv, 'base64')).toHaveLength(12);
    expect(Buffer.from(blob.authTag, 'base64')).toHaveLength(16);
    expect(JSON.stringify(blob)).not.toContain(FAKE_APP_PASSWORD);
    expect(Buffer.from(blob.ciphertext, 'base64').toString('utf8')).not.toContain(FAKE_APP_PASSWORD);
    expect(decryptCredentials(blob, ids)).toEqual(secret);
  });

  it('uses a fresh IV for every encryption', () => {
    const a = encryptCredentials(secret, ids);
    const b = encryptCredentials(secret, ids);
    expect(a.iv).not.toBe(b.iv);
    expect(a.ciphertext).not.toBe(b.ciphertext);
  });

  it('rejects a tampered auth tag, ciphertext or IV with a typed error', () => {
    const blob = encryptCredentials(secret, ids);
    for (const field of ['authTag', 'ciphertext', 'iv']) {
      const bad = { ...blob, [field]: flip(blob[field]) };
      expect(() => decryptCredentials(bad, ids)).toThrow(MailboxCryptoError);
    }
    try {
      decryptCredentials({ ...blob, authTag: flip(blob.authTag) }, ids);
    } catch (err) {
      expect(err.reason).toBe('decrypt_failed');
      expect(err.message).not.toContain(FAKE_APP_PASSWORD);
    }
  });

  it('rejects the wrong AAD (another user or another connection)', () => {
    const blob = encryptCredentials(secret, ids);
    expect(() => decryptCredentials(blob, { ...ids, userId: '64b000000000000000000002' })).toThrow(MailboxCryptoError);
    expect(() => decryptCredentials(blob, { ...ids, connectionId: '64b0000000000000000000ab' })).toThrow(MailboxCryptoError);
    expect(() => decryptCredentials(blob, { userId: ids.userId })).toThrow(MailboxCryptoError);
  });

  it('rejects a different key, an unknown key version and a missing blob', () => {
    const blob = encryptCredentials(secret, ids);
    expect(() => decryptCredentials({ ...blob, keyVersion: 2 }, ids)).toThrow(MailboxCryptoError);
    expect(() => decryptCredentials(null, ids)).toThrow(MailboxCryptoError);
    vi.stubEnv('MAILBOX_ENCRYPTION_KEY', 'fedcba9876543210'.repeat(4));
    resetEnvCache();
    expect(() => decryptCredentials(blob, ids)).toThrow(MailboxCryptoError);
  });

  it('refuses to encrypt without a key', () => {
    vi.stubEnv('MAILBOX_ENCRYPTION_KEY', '');
    resetEnvCache();
    expect(() => encryptCredentials(secret, ids)).toThrow(MailboxCryptoError);
  });
});
