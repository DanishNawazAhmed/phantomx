// URL rules R-URL-001..007 (scoring-and-rules.md §5.3). Works on parsed.urls; nothing is fetched.
import { isIPv4, isOrUnder, sameOrganisation, subdomainLabelCount, tldOf } from '../domains.js';

const LURE_PATH = /(login|signin|sign-in|verify|reset|account\/confirm|update-payment)/i;

function pathOf(href) {
  try {
    return new URL(href).pathname;
  } catch {
    return '';
  }
}

/** Evidence for the first matching URL plus the total match count. */
function firstOf(matches, toEvidence) {
  if (matches.length === 0) return null;
  return { ...toEvidence(matches[0]), matchCount: matches.length };
}

export const urlRules = [
  {
    id: 'R-URL-001',
    name: 'Anchor text domain differs from link domain',
    category: 'url',
    severity: 'high',
    description: 'The link text shows one domain but the link goes to another.',
    evaluate({ parsed }) {
      return firstOf(parsed.urls.filter((u) => u.mismatch), (u) => ({
        anchorText: u.displayText, hrefHost: u.domain, url: u.href
      }));
    }
  },
  {
    id: 'R-URL-002',
    name: 'Raw IP address as link host',
    category: 'url',
    severity: 'high',
    description: 'The link points to a numeric IP address instead of a named website.',
    evaluate({ parsed }) {
      return firstOf(parsed.urls.filter((u) => isIPv4(u.domain)), (u) => ({ url: u.href, host: u.domain }));
    }
  },
  {
    id: 'R-URL-003',
    name: 'URL shortener',
    category: 'url',
    severity: 'medium',
    description: 'The link uses a URL shortener, which hides the real destination.',
    evaluate({ parsed, brands }) {
      const matches = [];
      for (const u of parsed.urls) {
        const shortener = brands.shorteners.find((s) => isOrUnder(u.domain, s));
        if (shortener) matches.push({ url: u.href, shortenerHost: shortener });
      }
      return firstOf(matches, (m) => m);
    }
  },
  {
    id: 'R-URL-004',
    name: 'Four or more subdomain labels',
    category: 'url',
    severity: 'medium',
    description: 'The link host has a long chain of subdomains.',
    evaluate({ parsed }) {
      return firstOf(
        parsed.urls.filter((u) => subdomainLabelCount(u.domain) >= 4),
        (u) => ({ host: u.domain, labelCount: subdomainLabelCount(u.domain) })
      );
    }
  },
  {
    id: 'R-URL-005',
    name: 'Suspicious top-level domain',
    category: 'url',
    severity: 'low',
    description: 'The link host uses a top-level domain often seen in abuse.',
    evaluate({ parsed, brands }) {
      return firstOf(
        parsed.urls.filter((u) => brands.suspiciousTlds.includes(tldOf(u.domain))),
        (u) => ({ host: u.domain, tld: tldOf(u.domain) })
      );
    }
  },
  {
    id: 'R-URL-006',
    name: 'Credential-lure path on a host the sender does not own',
    category: 'url',
    severity: 'medium',
    description: 'A login, verify, or reset link points to a site that is not the sender’s own.',
    evaluate({ parsed }) {
      const fromDomain = parsed.from?.domain ?? null;
      return firstOf(
        parsed.urls.filter((u) => LURE_PATH.test(pathOf(u.href)) && (!fromDomain || !sameOrganisation(u.domain, fromDomain))),
        (u) => ({ path: pathOf(u.href), host: u.domain, fromDomain })
      );
    }
  },
  {
    id: 'R-URL-007',
    name: '@ in URL userinfo',
    category: 'url',
    severity: 'high',
    description: 'The link has an @ before the host, so the text before it can disguise the real destination.',
    evaluate({ parsed }) {
      const matches = [];
      for (const u of parsed.urls) {
        const m = /^https?:\/\/([^/?#]*)@/i.exec(u.href);
        if (m) matches.push({ url: u.href, userinfo: m[1], realHost: u.domain });
      }
      return firstOf(matches, (m) => m);
    }
  }
];
