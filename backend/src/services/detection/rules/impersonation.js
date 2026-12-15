// Impersonation rules R-IMP-001..005 (scoring-and-rules.md §5.1).
import { domainToUnicode } from 'node:url';
import { registrableDomain, normalizeDomain, isIPv4 } from '../domains.js';
import { levenshtein, normalizeDigits } from '../levenshtein.js';

const TITLE = /\b(ceo|cfo|coo|cto|cio|president|chairman|director|vice president|managing director|accounts payable|payroll)\b/i;
// Bounded quantifiers: the unbounded form was quadratic on a long display name with no "@" (ReDoS).
const EMAIL_IN_TEXT = /([a-z0-9._%+-]{1,64}@([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10}))/i;

const labelOf = (domain) => registrableDomain(domain).split('.')[0];
const lettersAndDigits = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');

export const impersonationRules = [
  {
    id: 'R-IMP-001',
    name: 'Brand name in display name, non-brand domain',
    category: 'impersonation',
    severity: 'high',
    description: 'Display name claims a protected brand but the sender domain is not that brand.',
    evaluate({ parsed, brands }) {
      const from = parsed.from;
      if (!from?.name || !from.domain) return null;
      const name = lettersAndDigits(from.name);
      const senderReg = registrableDomain(from.domain);
      for (const brand of brands.protectedBrands) {
        const label = labelOf(brand);
        if (label.length < 4 || !name.includes(label)) continue;
        if (registrableDomain(brand) === senderReg) continue;
        return { displayName: from.name, matchedBrand: brand, fromDomain: from.domain };
      }
      return null;
    }
  },
  {
    id: 'R-IMP-002',
    name: 'Lookalike sender domain',
    category: 'impersonation',
    severity: 'high',
    description: 'Sender domain is a near-copy of a protected brand (letter swaps, digit look-alikes, one or two edits).',
    evaluate({ parsed, brands }) {
      const from = parsed.from;
      if (!from?.domain || isIPv4(from.domain)) return null;
      const senderReg = registrableDomain(from.domain);
      const normalized = normalizeDigits(labelOf(from.domain));
      for (const brand of brands.protectedBrands) {
        const brandReg = registrableDomain(brand);
        if (brandReg === senderReg) continue;
        const label = brandReg.split('.')[0];
        if (label.length < 5) continue;
        const maxDistance = label.length >= 7 ? 2 : 1;
        const distance = levenshtein(normalized, label);
        if (distance <= maxDistance) {
          return { fromDomain: from.domain, brandDomain: brand, normalizedLabel: normalized, distance };
        }
      }
      return null;
    }
  },
  {
    id: 'R-IMP-003',
    name: 'Punycode (IDN) sender domain',
    category: 'impersonation',
    severity: 'high',
    description: 'Sender domain uses an xn-- encoded label, which can hide look-alike characters.',
    evaluate({ parsed }) {
      const domain = parsed.from?.domain;
      if (!domain) return null;
      // A raw UTF-8 (SMTPUTF8) header carries the IDN in Unicode form, not xn--, so a
      // homograph such as "pаypal.com" (Cyrillic а) must also fire this rule.
      // eslint-disable-next-line no-control-regex
      if (/[^\x00-\x7f]/.test(domain)) return { fromDomain: domain, decodedLabel: domain };
      if (!domain.split('.').some((l) => l.startsWith('xn--'))) return null;
      return { fromDomain: domain, decodedLabel: domainToUnicode(domain) };
    }
  },
  {
    id: 'R-IMP-004',
    name: 'Email address in display name at another domain',
    category: 'impersonation',
    severity: 'medium',
    description: 'The display name shows an email address whose domain differs from the real sender.',
    evaluate({ parsed }) {
      const from = parsed.from;
      if (!from?.name) return null;
      const m = EMAIL_IN_TEXT.exec(from.name);
      if (!m) return null;
      const shown = normalizeDomain(m[2]);
      if (!shown || registrableDomain(shown) === registrableDomain(from.domain)) return null;
      return { displayAddress: m[1].toLowerCase(), fromAddress: from.address };
    }
  },
  {
    id: 'R-IMP-005',
    name: 'Executive title from free-mail sender',
    category: 'impersonation',
    severity: 'high',
    description: 'Display name carries an executive or finance title but the mail comes from a free-mail provider.',
    evaluate({ parsed, brands }) {
      const from = parsed.from;
      if (!from?.name || !from.domain) return null;
      const title = TITLE.exec(from.name);
      if (!title) return null;
      if (!brands.freeMail.includes(registrableDomain(from.domain))) return null;
      return { displayName: from.name, matchedTitle: title[1].toLowerCase(), fromDomain: from.domain };
    }
  }
];
