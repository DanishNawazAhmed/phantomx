/**
 * Smoke test for the shared synthetic fixtures (tests/fixtures/*.eml).
 * Guards the facts other owners assert against: every fixture exists, is
 * small, contains only synthetic hosts, parses without throwing, and the
 * attachment hashes match tests/fixtures/README.md.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { simpleParser } from 'mailparser';

const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');
const EXPECTED = [
  'bec-wire.eml', 'html-only.eml', 'injection.eml', 'legit-bank-alert.eml',
  'legit-newsletter.eml', 'malformed.eml', 'phish-attachment.eml', 'phish-credential.eml',
];
const read = (f) => readFileSync(path.join(dir, f));

describe('test fixtures', () => {
  it('contains exactly the agreed fixture set plus README', () => {
    expect(readdirSync(dir).filter((f) => f.endsWith('.eml')).sort()).toEqual(EXPECTED);
    expect(readdirSync(dir)).toContain('README.md');
  });

  for (const f of EXPECTED) {
    it(`${f}: small, ASCII, synthetic hosts only, parses`, async () => {
      const buf = read(f);
      expect(buf.length).toBeLessThan(8 * 1024);
      expect([...buf].every((b) => b < 128)).toBe(true);
      const hosts = buf.toString('latin1').match(/(?<=https?:\/\/(?:[^/\s"@]*@)?)[a-z0-9.-]+/gi) || [];
      // Real brand hosts appear only as the visible text / userinfo of disguised links.
      for (const h of hosts.filter((x) => !/^www\.(microsoft|docusign)\.com$/i.test(x))) {
        expect(h.toLowerCase(), `${f}: ${h}`).toMatch(
          /(^|\.)(example\.(com|net|org)|[a-z0-9-]+\.example|[a-z0-9-]+\.test|micros0ft-login\.top|bit\.ly)$|^(198\.51\.100|203\.0\.113)\.\d+$/,
        );
      }
      await expect(simpleParser(buf)).resolves.toBeTruthy();
    });
  }

  it('phish-attachment hashes match the README', async () => {
    const p = await simpleParser(read('phish-attachment.eml'));
    const got = Object.fromEntries(p.attachments.map((a) => [a.filename, createHash('sha256').update(a.content).digest('hex')]));
    expect(got).toEqual({
      'invoice.pdf.exe': '0882f4b83c79f4b572ec3c58e8f95518c343ca0152cea9d59cde0735e798c299',
      'remittance.html': '161f5d04c391bae0bbb906946a8a78b6bc7832b641d7bd650abf1021eb49c9e6',
    });
    const readme = read('README.md').toString('utf8');
    for (const h of Object.values(got)) expect(readme).toContain(h);
  });
});
