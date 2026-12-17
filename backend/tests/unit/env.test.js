import { describe, it, expect } from 'vitest';
import { buildEnv } from '../../src/config/env.js';

const base = { MONGODB_URI: 'mongodb://localhost/x', JWT_SECRET: 'k7Qp2Vx9Lm4Rt8Wz1Bn6Yc3Hf5Jd0GsE' };

describe('config/env', () => {
  it('fails fast when MONGODB_URI is missing', () => {
    expect(() => buildEnv({ JWT_SECRET: 'k7Qp2Vx9Lm4Rt8Wz1Bn6Yc3Hf5Jd0GsE' })).toThrow(/MONGODB_URI/);
  });

  it('fails fast when JWT_SECRET is too short', () => {
    expect(() => buildEnv({ ...base, JWT_SECRET: 'short' })).toThrow(/JWT_SECRET/);
  });

  it('applies defaults and turns optional integrations off when unset', () => {
    const env = buildEnv(base);
    expect(env.PORT).toBe(5000);
    expect(env.GEMINI_MODEL).toBe('gemini-3.8-flash');
    expect(env.MAX_EML_BYTES).toBe(5 * 1024 * 1024);
    expect(env.features).toEqual({
      gemini: false, virustotal: false, urlhaus: false, abuseipdb: false, mailboxEncryption: false, gmailOAuth: false
    });
  });

  it('treats empty optional keys as unconfigured', () => {
    expect(buildEnv({ ...base, GEMINI_API_KEY: '  ' }).features.gemini).toBe(false);
    expect(buildEnv({ ...base, GEMINI_API_KEY: 'abc' }).features.gemini).toBe(true);
  });

  it('rejects a malformed MAILBOX_ENCRYPTION_KEY', () => {
    expect(() => buildEnv({ ...base, MAILBOX_ENCRYPTION_KEY: 'nothex' })).toThrow(/MAILBOX_ENCRYPTION_KEY/);
  });

  it('enables Gmail OAuth only when client, secret, redirect and encryption key are all set', () => {
    const full = {
      ...base,
      GOOGLE_CLIENT_ID: 'id',
      GOOGLE_CLIENT_SECRET: 'secret',
      GOOGLE_REDIRECT_URI: 'http://localhost:5000/api/mailbox/gmail/callback'
    };
    expect(buildEnv(full).features.gmailOAuth).toBe(false);
    expect(buildEnv({ ...full, MAILBOX_ENCRYPTION_KEY: 'a'.repeat(64) }).features.gmailOAuth).toBe(true);
  });

  it('does not allow an upload cap above 5 MB', () => {
    expect(() => buildEnv({ ...base, MAX_EML_BYTES: String(6 * 1024 * 1024) })).toThrow(/MAX_EML_BYTES/);
  });
});
