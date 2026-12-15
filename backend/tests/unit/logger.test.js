import { describe, it, expect } from 'vitest';
import { redact } from '../../src/utils/logger.js';

describe('utils/logger redact', () => {
  it('masks secret-looking keys at any depth', () => {
    const out = redact({ user: 'a', password: 'p', nested: { refreshToken: 't', apiKey: 'k', ok: 1 } });
    expect(out).toEqual({ user: 'a', password: '[REDACTED]', nested: { refreshToken: '[REDACTED]', apiKey: '[REDACTED]', ok: 1 } });
  });
});
