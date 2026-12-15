import { describe, it, expect } from 'vitest';
import { sanitizeUrl, paramRemovalKind, SENSITIVE_PARAMS } from '../../../src/services/threat-intelligence/sanitizeUrl.js';

describe('ti/sanitizeUrl', () => {
  it('matches the scoring-and-rules §7.1 example: only micros0ft-login.top/verify is sent', () => {
    const s = sanitizeUrl('https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst');
    expect(s).toMatchObject({ ok: true, url: 'https://micros0ft-login.top/verify', domainOnly: false });
    expect(s.removedParams).toEqual(['session', 'user']);
  });

  it('removes each of the eight spec parameters, any case', () => {
    for (const p of SENSITIVE_PARAMS) {
      for (const name of [p, p.toUpperCase()]) {
        const s = sanitizeUrl(`https://phx-shop.top/item?id=7&${name}=abc123&color=red`);
        expect(s.ok, name).toBe(true);
        if (s.domainOnly) {
          expect(['reset', 'password']).toContain(p); // reset/password params make it a private link
          expect(s.url).toBeNull();
        } else {
          expect(s.url, name).toBe('https://phx-shop.top/item?id=7&color=red');
        }
        expect(s.removedParams).toContain(name.toLowerCase());
      }
    }
  });

  it('removes token/session variants and personal identifiers but keeps look-alike harmless names', () => {
    const s = sanitizeUrl('https://phx-app.top/p?access_token=a&id_token=b&session_id=c&SessionID=d&api_key=e&x-signature=f'
      + '&otp=1&jwt=x&email=analyst%40example.com&uid=42&utm_source=mail&keyword=shoes&author=sam&zipcode=00000&page=2');
    expect(s.ok).toBe(true);
    expect(s.url).toBeNull(); // otp/jwt → private auth link → domain only
    expect(s.domainOnly).toBe(true);
    expect(s.removedParams).toEqual(expect.arrayContaining(['access_token', 'id_token', 'session_id', 'sessionid', 'api_key', 'x-signature', 'otp', 'jwt', 'email', 'uid']));
    for (const keep of ['utm_source', 'keyword', 'author', 'zipcode', 'page']) expect(paramRemovalKind(keep), keep).toBeNull();

    const plain = sanitizeUrl('https://phx-app.top/p?access_token=a&uid=42&keyword=shoes&page=2');
    expect(plain.url).toBe('https://phx-app.top/p?keyword=shoes&page=2');
  });

  it('keeps the original encoding and order of the remaining parameters', () => {
    const s = sanitizeUrl('https://phx-app.top/s?q=a%20b+c&token=t&z=%2F&a=1');
    expect(s.url).toBe('https://phx-app.top/s?q=a%20b+c&z=%2F&a=1');
  });

  it('drops userinfo and the fragment (fragments often carry tokens)', () => {
    const s = sanitizeUrl('https://brand.phx-login.top@phx-evil.top/x#access_token=abc');
    expect(s).toMatchObject({ ok: true, url: 'https://phx-evil.top/x', host: 'phx-evil.top', strippedUserinfo: true, strippedFragment: true });
    expect(sanitizeUrl('ftp://user:pw@phx-files.top/a.zip').url).toBe('ftp://phx-files.top/a.zip');
  });

  it('sends only the domain for private reset / auth links', () => {
    const cases = {
      'https://phx-bank.top/reset-password?id=1': 'reset_or_auth_path',
      'https://phx-bank.top/account/forgot/step2': 'reset_or_auth_path',
      'https://phx-bank.top/oauth2/authorize?client_id=x&state=y': 'reset_or_auth_path',
      'https://phx-news.top/unsubscribe/42': 'reset_or_auth_path',
      'https://phx-bank.top/x?reset=1': 'reset_or_auth_parameter',
      'https://phx-bank.top/x?password=hunter2': 'reset_or_auth_parameter',
      'https://phx-bank.top/x?resetToken=abc': 'reset_or_auth_parameter',
      'https://phx-bank.top/l/aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z': 'token_in_path',
      'https://phx-bank.top/v/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLXZhbHVl': 'token_in_path'
    };
    for (const [url, reason] of Object.entries(cases)) {
      const s = sanitizeUrl(url);
      expect(s, url).toMatchObject({ ok: true, url: null, host: new URL(url).hostname, domainOnly: true, domainOnlyReason: reason });
    }
  });

  it('keeps ordinary lure paths such as /verify and /login as URL lookups', () => {
    for (const url of ['https://phx-lure.top/verify', 'https://phx-lure.top/owa/login', 'https://phx-lure.top/account/confirm', 'https://phx-lure.top/a/short-id-123']) {
      expect(sanitizeUrl(url), url).toMatchObject({ ok: true, domainOnly: false, url });
    }
  });

  it('refuses non-canonical numeric IP hosts that WHATWG would rewrite', () => {
    for (const url of ['http://017.0.0.1/', 'http://0x7f.1/', 'http://2130706433/', 'http://127.1/', 'http://0xC6.51.100.1/x']) {
      expect(sanitizeUrl(url), url).toEqual({ ok: false, reason: 'non_canonical_ip_host' });
    }
    expect(sanitizeUrl('http://8.8.8.8/x?token=1')).toMatchObject({ ok: true, url: 'http://8.8.8.8/x' });
  });

  it('rejects unusable input', () => {
    expect(sanitizeUrl('javascript:alert(1)')).toEqual({ ok: false, reason: 'unsupported_scheme' });
    expect(sanitizeUrl('mailto:a@phx.top')).toEqual({ ok: false, reason: 'unsupported_scheme' });
    expect(sanitizeUrl('data:text/html,x')).toEqual({ ok: false, reason: 'unsupported_scheme' });
    for (const bad of ['', '   ', 'not a url', `https://phx.top/${'a'.repeat(2100)}`, null, undefined, 42, {}]) {
      expect(sanitizeUrl(bad).ok, String(bad).slice(0, 20)).toBe(false);
    }
  });
});
