// URL rules R-URL-001..008 (scoring-and-rules.md §5.3). Works on parsed.urls; nothing is fetched.
import { domainToASCII, domainToUnicode } from 'node:url';
import { isIPv4, isOrUnder, registrableDomain, sameOrganisation, subdomainLabelCount, tldOf } from '../domains.js';

const LURE_PATH = /(login|signin|sign-in|verify|reset|account\/confirm|update-payment)/i;

// R-URL-008: lower-case Cyrillic, Greek, Armenian and Latin-extended letters that look like ASCII letters.
const CONFUSABLES = new Map(Object.entries({
  а: 'a', в: 'b', с: 'c', ԁ: 'd', е: 'e', ё: 'e', һ: 'h', і: 'i', ї: 'i', ј: 'j', к: 'k', ӏ: 'l', м: 'm', п: 'n',
  о: 'o', р: 'p', ԛ: 'q', г: 'r', ѕ: 's', т: 't', ц: 'u', ν: 'v', ѵ: 'v', ԝ: 'w', х: 'x', у: 'y', ү: 'y', з: '3',
  α: 'a', ε: 'e', ι: 'i', κ: 'k', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x', γ: 'y',
  հ: 'h', ո: 'n', օ: 'o', ս: 'u', ց: 'g',
  ɑ: 'a', ɡ: 'g', ı: 'i', ɩ: 'i', ȷ: 'j', ɴ: 'n', ɪ: 'i', ʏ: 'y'
}));
const NON_LATIN_LOOKALIKE_SCRIPT = /[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}]/u;
const skeletonOf = (label) => [...label].map((c) => CONFUSABLES.get(c) ?? c).join('');

/**
 * Why a decoded host label is deceptive, or null: "mixed-script" (Latin letters next to
 * Cyrillic/Greek/Armenian ones, as in "pаypal") or "all-lookalike" (every character maps to an
 * ASCII look-alike, as in all-Cyrillic "аррӏе"). Genuine IDNs such as "münchen" or "пример" are not flagged.
 */
function deceptiveLabel(label) {
  if (/^[\x20-\x7e]*$/.test(label)) return null;
  if (/[a-z]/.test(label) && NON_LATIN_LOOKALIKE_SCRIPT.test(label)) return 'mixed-script';
  const skeleton = skeletonOf(label);
  if (skeleton !== label && /^[a-z0-9-]+$/.test(skeleton)) return 'all-lookalike';
  return null;
}

const toAscii = (host) => domainToASCII(host ?? '') || String(host ?? '').toLowerCase();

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
  },
  {
    id: 'R-URL-008',
    name: 'Look-alike (IDN homograph) link host',
    category: 'url',
    severity: 'high',
    description: 'The link host uses foreign letters that look like Latin ones (for example a Cyrillic "а" in "pаypal"), so it imitates another site.',
    evaluate({ parsed, brands }) {
      const fromAscii = parsed.from?.domain ? toAscii(parsed.from.domain) : null;
      const matches = [];
      for (const u of parsed.urls) {
        const host = toAscii(u.domain);
        if (!host || isIPv4(host)) continue;
        const labels = host.split('.');
        // eslint-disable-next-line no-control-regex
        if (!labels.some((l) => l.startsWith('xn--')) && !/[^\x00-\x7f]/.test(u.domain ?? '')) continue;
        // The sender's own IDN site is R-IMP-003's job; do not count it twice.
        if (fromAscii && sameOrganisation(host, fromAscii)) continue;
        const decoded = domainToUnicode(host) || host;
        const reasons = decoded.split('.').map(deceptiveLabel).filter(Boolean);
        if (reasons.length === 0) continue;
        const skeletonHost = decoded.split('.').map(skeletonOf).join('.');
        const brand = (brands?.protectedBrands ?? []).find((b) => registrableDomain(b) === registrableDomain(skeletonHost));
        matches.push({
          url: u.href,
          host,
          decodedHost: decoded,
          looksLike: skeletonHost,
          reason: reasons[0],
          ...(brand ? { brandDomain: brand } : {})
        });
      }
      return firstOf(matches, (m) => m);
    }
  }
];
