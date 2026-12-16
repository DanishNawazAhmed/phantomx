// Phase 6 security review: frontend hardening checks (P6-2, P6-3, P6-4).
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { sanitizeEmailHtml } from '../../src/lib/sanitizeEmailHtml.js';
import { apiDownload } from '../../src/services/api.js';

afterEach(() => vi.restoreAllMocks());

describe('P6-2 sanitizeEmailHtml: CSS escape tricks', () => {
  it('drops inline styles that hide url() behind CSS escapes or image-set()', () => {
    const out = sanitizeEmailHtml(
      '<div style="background:u\\72l(https://evil.test/a.png)">a</div>' +
      '<div style="background-image:image-set(\'https://evil.test/b.png\' 1x)">b</div>' +
      '<p style="color:red">ok</p>'
    );
    expect(out).not.toContain('evil.test');
    expect(out).toContain('style="color:red"');
  });
});

describe('P6-3 apiDownload: hostile Content-Disposition', () => {
  const dl = (cd) => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('x', { status: 200, headers: { 'Content-Disposition': cd } }));
    return apiDownload('/reports/x/pdf');
  };

  it('does not throw on a malformed percent escape', async () => {
    const { filename } = await dl("attachment; filename*=UTF-8''bad%E0%A4%A.pdf");
    expect(filename).toMatch(/^[A-Za-z0-9._-]+$/);
  });

  it('strips path separators and leading dots', async () => {
    const { filename } = await dl('attachment; filename="../../etc/passwd"');
    expect(filename).not.toMatch(/^\.|[/\\]/);
    expect(filename).toMatch(/^[A-Za-z0-9._-]+$/);
  });
});

describe('frontend source invariants (XSS, token storage, live links)', () => {
  const files = [];
  const walk = (d) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(jsx?|tsx?)$/.test(f)) files.push([p, readFileSync(p, 'utf8')]);
    }
  };
  walk(join(__dirname, '..', '..', 'src'));

  it('never uses dangerouslySetInnerHTML, localStorage, eval or window.open', () => {
    for (const [p, src] of files) {
      const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
      expect(code, p).not.toMatch(/dangerouslySetInnerHTML|localStorage|\beval\(|window\.open\(/);
    }
  });

  it('only internal or MITRE anchors exist, and external ones are rel="noopener noreferrer"', () => {
    for (const [p, src] of files) {
      for (const m of src.matchAll(/<a\b[^>]*>/g)) {
        const href = /href=(\{[^}]*\}|"[^"]*")/.exec(m[0])?.[1];
        if (!href || /^"#/.test(href)) continue; // in-page anchors (skip link)
        expect(m[0], p).toMatch(/rel="noopener noreferrer"/);
        // The only external link is the MITRE technique link, built from a strict T####(.###) regex.
        expect(p, href).toMatch(/investigation[\\/]sections\.jsx$/);
        expect(src).toMatch(/https:\/\/attack\.mitre\.org\/techniques\//);
      }
    }
  });
});

describe('P6-4 Login redirect', () => {
  it('ignores a backslash path in router state and goes home', async () => {
    const { MemoryRouter, Routes, Route } = await import('react-router-dom');
    const { AuthProvider } = await import('../../src/auth/AuthContext.jsx');
    const { default: Login } = await import('../../src/pages/Login.jsx');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (String(url).includes('/auth/login')) {
        return new Response(JSON.stringify({ token: 'h.p.s', user: { id: 'u1', email: 'a@example.test', name: 'A' } }), { status: 200 });
      }
      return new Response(JSON.stringify({ user: { id: 'u1', email: 'a@example.test', name: 'A' } }), { status: 200 });
    });
    render(
      <MemoryRouter initialEntries={[{ pathname: '/login', state: { from: '/\\evil.test' } }]}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/" element={<p>home page</p>} />
            <Route path="*" element={<p>other page</p>} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );
    await userEvent.type(screen.getByLabelText(/email/i), 'a@example.test');
    await userEvent.type(screen.getByLabelText(/password/i), 'Password123!');
    await userEvent.click(screen.getByRole('button', { name: /sign in|log in/i }));
    expect(await screen.findByText('home page')).toBeInTheDocument();
  });
});
