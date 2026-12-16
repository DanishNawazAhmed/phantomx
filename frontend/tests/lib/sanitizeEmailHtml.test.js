import { describe, it, expect } from 'vitest';
import { sanitizeEmailHtml, buildPreviewDocument } from '../../src/lib/sanitizeEmailHtml.js';
import { defangText } from '../../src/lib/format.js';

describe('sanitizeEmailHtml', () => {
  it('drops scripts, event handlers, forms and iframes', () => {
    const out = sanitizeEmailHtml('<p onclick="x()">Hi</p><script>alert(1)</script><img src=x onerror="alert(2)"><form action="https://evil.test"><input name=p></form><iframe src="https://evil.test"></iframe>');
    expect(out).toContain('Hi');
    expect(out).not.toMatch(/script|onerror|onclick|<form|<input|<iframe|evil\.test/i);
  });

  it('removes every link target and labels it defanged', () => {
    const out = sanitizeEmailHtml('<a href="https://login.evil.test/x">Click</a><a href="javascript:alert(1)">J</a>');
    expect(out).not.toMatch(/href=/i);
    expect(out).toContain('Click');
    expect(out).toContain('Link (disabled)');
    expect(out).not.toContain('https://login.evil.test');
  });

  it('blocks remote images but keeps small inline data images', () => {
    const out = sanitizeEmailHtml('<img src="https://track.evil.test/p.gif"><img src="data:image/png;base64,iVBORw0KGgo=">');
    expect(out).not.toContain('track.evil.test');
    expect(out).toContain('[remote image blocked]');
    expect(out).toContain('data:image/png;base64');
  });

  it('strips CSS that can load remote content', () => {
    const out = sanitizeEmailHtml('<div style="background:url(https://evil.test/a.png)">x</div><style>@import "https://evil.test/a.css";</style>');
    expect(out).not.toContain('evil.test');
  });

  it('wraps output in a document with a strict CSP', () => {
    const doc = buildPreviewDocument('<p>ok</p>');
    expect(doc).toContain("default-src 'none'");
    expect(doc).toContain("form-action 'none'");
    expect(doc).toContain('<p>ok</p>');
  });
});

describe('defangText', () => {
  it('defangs URLs, emails and IPs and is idempotent', () => {
    const once = defangText('Visit https://evil.example.com/a or mail bob@evil.example.com from 10.0.0.1');
    expect(once).not.toMatch(/https:\/\/|evil\.example\.com|bob@|10\.0\.0\.1/);
    expect(once).toContain('hxxps');
    expect(defangText(once)).toBe(once);
  });
});
