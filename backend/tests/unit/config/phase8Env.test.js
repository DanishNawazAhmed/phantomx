import { describe, it, expect } from 'vitest';
import {
  buildEnv,
  readTiDailyLimits,
  TI_DAILY_BUDGET_DEFAULTS,
  TI_USER_DAILY_DEFAULT,
  PROCESSING_STALE_MINUTES_DEFAULT
} from '../../../src/config/env.js';

// Phase 8 A3 (TI budgets parsed in config/env.js) and A1 (PROCESSING_STALE_MINUTES).
const base = { MONGODB_URI: 'mongodb://localhost/x', JWT_SECRET: 'k7Qp2Vx9Lm4Rt8Wz1Bn6Yc3Hf5Jd0GsE' };

describe('config/env: threat-intel daily budgets (A3)', () => {
  it('keeps the same defaults: VT 400, AbuseIPDB 900, URLhaus 5000, per user 100', () => {
    expect(TI_DAILY_BUDGET_DEFAULTS).toEqual({ virustotal: 400, abuseipdb: 900, urlhaus: 5000 });
    expect(TI_USER_DAILY_DEFAULT).toBe(100);
    expect(readTiDailyLimits({})).toEqual({ virustotal: 400, abuseipdb: 900, urlhaus: 5000, perUser: 100 });
  });

  it('reads valid overrides, including 0, and trims whitespace', () => {
    expect(
      readTiDailyLimits({
        TI_DAILY_BUDGET_VIRUSTOTAL: ' 250 ',
        TI_DAILY_BUDGET_ABUSEIPDB: '0',
        TI_DAILY_BUDGET_URLHAUS: '1000000',
        TI_USER_DAILY_PROVIDER_CALLS: '7'
      })
    ).toEqual({ virustotal: 250, abuseipdb: 0, urlhaus: 1_000_000, perUser: 7 });
  });

  it('falls back to the default for empty, negative, fractional, huge or non-numeric values', () => {
    expect(
      readTiDailyLimits({
        TI_DAILY_BUDGET_VIRUSTOTAL: '',
        TI_DAILY_BUDGET_ABUSEIPDB: '-5',
        TI_DAILY_BUDGET_URLHAUS: 'lots',
        TI_USER_DAILY_PROVIDER_CALLS: '2.5'
      })
    ).toEqual({ virustotal: 400, abuseipdb: 900, urlhaus: 5000, perUser: 100 });
    expect(readTiDailyLimits({ TI_DAILY_BUDGET_VIRUSTOTAL: '1000001' }).virustotal).toBe(400);
  });

  it('getEnv exposes the parsed budgets, and an invalid budget never stops the server', () => {
    const env = buildEnv({ ...base, TI_DAILY_BUDGET_VIRUSTOTAL: '12', TI_USER_DAILY_PROVIDER_CALLS: 'nope' });
    expect(env.TI_DAILY_BUDGET_VIRUSTOTAL).toBe(12);
    expect(env.TI_USER_DAILY_PROVIDER_CALLS).toBe(100);
    expect(env.TI_DAILY_BUDGET_ABUSEIPDB).toBe(900);
  });
});

describe('config/env: PROCESSING_STALE_MINUTES (A1)', () => {
  it('defaults to 5', () => {
    expect(PROCESSING_STALE_MINUTES_DEFAULT).toBe(5);
    expect(buildEnv(base).PROCESSING_STALE_MINUTES).toBe(5);
  });

  it('accepts 2 to 1440 (review F3: minimum raised from 1) and fails fast outside that range', () => {
    expect(buildEnv({ ...base, PROCESSING_STALE_MINUTES: '2' }).PROCESSING_STALE_MINUTES).toBe(2);
    expect(buildEnv({ ...base, PROCESSING_STALE_MINUTES: '1440' }).PROCESSING_STALE_MINUTES).toBe(1440);
    for (const bad of ['0', '1', '1441', 'soon', '2.5']) {
      expect(() => buildEnv({ ...base, PROCESSING_STALE_MINUTES: bad }), bad).toThrow(/PROCESSING_STALE_MINUTES/);
    }
  });
});
