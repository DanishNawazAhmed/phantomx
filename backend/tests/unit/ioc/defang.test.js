import { describe, it, expect } from 'vitest';
import { defang, refang } from '../../../src/services/ioc/defang.js';

describe('ioc/defang', () => {
  it('defangs each IOC type', () => {
    expect(defang('https://evil.example.net/login?a=1.2', 'url')).toBe('hxxps://evil[.]example[.]net/login?a=1.2');
    expect(defang('http://203.0.113.5:8080/x.php', 'url')).toBe('hxxp://203[.]0[.]113[.]5:8080/x.php');
    expect(defang('ftp://files.example.net/a', 'url')).toBe('fxp://files[.]example[.]net/a');
    expect(defang('https://www.brand.test@evil.test/a', 'url')).toBe('hxxps://www[.]brand[.]test[@]evil[.]test/a');
    expect(defang('evil.example.net', 'domain')).toBe('evil[.]example[.]net');
    expect(defang('203.0.113.5', 'ipv4')).toBe('203[.]0[.]113[.]5');
    expect(defang('first.last@evil.example.net', 'email')).toBe('first.last[@]evil[.]example[.]net');
  });

  it('leaves filenames and hashes unchanged', () => {
    expect(defang('invoice.pdf.exe', 'filename')).toBe('invoice.pdf.exe');
    const h = '0882f4b83c79f4b572ec3c58e8f95518c343ca0152cea9d59cde0735e798c299';
    expect(defang(h, 'sha256')).toBe(h);
  });

  it('no longer contains a clickable scheme or a resolvable host', () => {
    const d = defang('https://micros0ft-login.top/verify?session=abc', 'url');
    expect(d).not.toMatch(/https?:\/\//);
    expect(d).not.toContain('micros0ft-login.top');
  });

  it('round-trips through refang for every type', () => {
    const cases = [
      ['https://micros0ft-login.top/verify?session=8f2c1e7d9a&user=analyst', 'url'],
      ['http://203.0.113.45/owa/login', 'url'],
      ['https://www.docusign.com@docusign-review.test/sign/envelope?id=phx-0001', 'url'],
      ['ftp://files.example.net/pub/a.txt', 'url'],
      ['https://sub.example.net:8443/p/a.b.c#frag', 'url'],
      ['docs.secure.login.account.docusign-review.test', 'domain'],
      ['198.51.100.77', 'ipv4'],
      ['alex.morgan.cfo.phx@proton.me', 'email'],
    ];
    for (const [value, type] of cases) expect(refang(defang(value, type)), value).toBe(value);
  });

  it('refangs common analyst variants', () => {
    expect(refang('hXXps://evil[dot]example(.)net/a')).toBe('https://evil.example.net/a');
    expect(refang('hxxp[:]//evil{.}test')).toBe('http://evil.test');
    expect(refang('user[at]evil[.]test')).toBe('user@evil.test');
    expect(refang('fxp://files[.]example[.]net')).toBe('ftp://files.example.net');
  });

  it('handles non-string input safely', () => {
    expect(defang(null, 'url')).toBe('');
    expect(refang(undefined)).toBe('');
  });
});
