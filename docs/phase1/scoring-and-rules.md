# PhantomX Phase 1: Scoring and Rules (Design, no code)

**Author:** Fade | **Status:** approved in Phase 1; implemented in Phase 4 (`services/scoring/`) | **Source:** SPEC.md sections 2B, 2C, 2E, 2F, 2G, 2H

Originally design only; now implemented in `backend/src/services/scoring/` and `config/scoringDefaults.js`. All names are camelCase. Sample domains in the examples are fictional and are never fetched.

---

## 1. Scoring model (Module F)

```
categoryApplied[c] = min(sum of item pointsRaw in c, cap[c])     (items trimmed in order, see 1.1)
baseScore          = sum of categoryApplied for the 7 fixed categories
aiApplied          = clamp(AI modifier, -10, +10), only when aiAnalysis.status = "completed", else 0
finalScore         = clamp(baseScore + aiApplied, 0, 100)
band               = Low 0-19 | Moderate 20-39 | High 40-69 | Critical 70-100
```

### 1.1 Cap trimming (deterministic)
- Sort a category's items by `pointsRaw` descending, then `factorId` ascending.
- Walk the list with a running headroom = cap minus points already applied.
- `pointsApplied = min(pointsRaw, headroom)`. `capApplied = true` when `pointsApplied < pointsRaw`.

### 1.2 Category caps

| category | cap (max points) | items come from |
|---|---|---|
| impersonation | 25 | rules R-IMP-* |
| headerMismatch | 20 | rules R-HDR-* |
| url | 25 | rules R-URL-* |
| attachment | 25 | rules R-ATT-* |
| socialEngineering | 15 | rules R-SE-* |
| authentication | 15 | auth items (section 2) |
| threatIntel | 30 | TI items (section 3) |
| aiModifier | +/-10 | AI (section 4), applied after the caps |

Sum of caps is 155, so the 0-100 clamp is the final guard.

---

## 2. Authentication points (Module C)

Every auth item is labelled in its justification as `"Header-Observed (Unverified Independently)"`.

| factorId | result | points |
|---|---|---|
| auth.spf | fail | 6 |
| auth.spf | softfail | 3 |
| auth.spf | none | 2 |
| auth.spf | neutral, unknown, pass | 0 |
| auth.dkim | fail | 6 |
| auth.dkim | softfail | 3 |
| auth.dkim | none | 2 |
| auth.dkim | neutral, unknown, pass | 0 |
| auth.dmarc | fail | 8 |
| auth.dmarc | softfail | 4 |
| auth.dmarc | none | 2 |
| auth.dmarc | neutral, unknown, pass | 0 |
| auth.dkimAlignment | DKIM passes but `d=` domain is not aligned with From | 4 |

Notes:
- From vs Return-Path mismatch is scored once, in R-HDR-002, not again here.
- `unknown` (no header evidence) is 0 by the missing-data rule.

---

## 3. Threat intelligence points (Module E)

| source | observed result | points |
|---|---|---|
| VirusTotal (url, domain, or file) | malicious 1-2 | 10 |
| VirusTotal | malicious 3-5 | 18 |
| VirusTotal | malicious 6 or more | 25 |
| VirusTotal | malicious 0, suspicious 1 or more | 4 |
| URLhaus | URL listed as malware or phishing | 20 |
| AbuseIPDB | abuse confidence 0-24 | 0 |
| AbuseIPDB | abuse confidence 25-49 | 5 |
| AbuseIPDB | abuse confidence 50-74 | 12 |
| AbuseIPDB | abuse confidence 75-100 | 20 |
| any | not_found, unavailable, rate_limited, unconfigured | 0 |

Rules:
- **One indicator, one score:** when several providers check the same indicator, take the highest of them, so a URL checked by VirusTotal and URLhaus is not counted twice.
- Indicators then add up, and the threatIntel cap of 30 applies.
- An item is emitted into `scoreBreakdown` only when `pointsRaw > 0`. The TI section of the investigation still shows the zero-point statuses.

---

## 4. AI modifier (Module D)

- The model returns one integer proposal. The backend clamps it to -10 to +10 and records `capApplied` when it clamps.
- Applied only when `aiAnalysis.status = "completed"`. Timeout, 429, missing key, or invalid JSON means 0.
- Proposed guardrail (for approval): AI cannot raise a score that is 0 before AI. Without deterministic signals, AI adds nothing.

---

## 5. Rule catalogue (Module B)

Format: `R-<CAT>-NNN`. Weight is the default points (pointsRaw). Keyword rules are low weight (2-5 points each). The catalogue has **28 rules** (R-ATT-007 and R-SE-006 added in Phase 8, security finding D-03; R-URL-008 added after Phase 9 to close the look-alike link gap); weights live in `backend/src/config/scoringDefaults.js`.

### 5.1 Impersonation (`impersonation`, cap 25)

| ruleId | name | severity | weight | evidence recorded | false-positive notes |
|---|---|---|---|---|---|
| R-IMP-001 | Display name claims a protected brand from a non-brand domain | high | 12 | displayName, matchedBrand, fromDomain | Third-party newsletters that name a brand; forwarded mail |
| R-IMP-002 | Lookalike sender domain | high | 15 | fromDomain, brandDomain, normalizedLabel, distance | Short brand names. Length rule below limits hits |
| R-IMP-003 | Punycode/IDN sender domain (`xn--`) | high | 12 | fromDomain, decodedLabel | Real non-Latin domains. Reviewer should weigh it low when no brand matches |
| R-IMP-004 | Display name holds an email address at a different domain | medium | 8 | displayAddress, fromAddress | Mailing lists, forwarding, some CRM tools |
| R-IMP-005 | Executive or finance title in display name from a free-mail domain | high | 15 | displayName, matchedTitle, fromDomain | Small firms where owners use personal mail |

**R-IMP-002 method:** lowercase the second-level label, map leetspeak (0 to o, 1 to l, 3 to e, 4 to a, 5 to s), then compare with each protected brand label.
- Normalized equal to brand but original differs: distance 0, fires.
- Brand label length 5-6: distance 1 fires.
- Brand label length 7 or more: distance 1 or 2 fires.
- Shorter labels never fire, to avoid matching ordinary words.

### 5.2 Header mismatch (`headerMismatch`, cap 20)

| ruleId | name | severity | weight | evidence recorded | false-positive notes |
|---|---|---|---|---|---|
| R-HDR-001 | Reply-To domain differs from From domain | medium | 8 | fromAddress, replyToAddress | Helpdesk and ticketing tools, vendor mail |
| R-HDR-002 | Return-Path domain differs from From domain | medium | 6 | fromAddress, returnPathAddress | Bulk senders use their own bounce domains, so weight is kept low |

Domains are compared as registrable domains (`mail.example.com` equals `example.com`).

### 5.3 URL (`url`, cap 25)

| ruleId | name | severity | weight | evidence recorded | false-positive notes |
|---|---|---|---|---|---|
| R-URL-001 | Anchor text domain differs from href domain | high | 12 | anchorText, hrefHost | Email tracking redirects. Only fires when anchor text shows a domain |
| R-URL-002 | Raw IPv4 address as URL host | high | 12 | url, host | Router, NAS, and internal admin pages |
| R-URL-003 | Known URL shortener | medium | 6 | url, shortenerHost | Marketing links |
| R-URL-004 | Four or more subdomain labels | medium | 5 | host, labelCount | CDNs, SaaS tenants, tracking hosts |
| R-URL-005 | Suspicious TLD | low | 4 | host, tld | Some legitimate businesses use these TLDs |
| R-URL-006 | Credential-lure path on a host the sender does not own | medium | 8 | path, host, fromDomain | Password-reset links from third-party identity hosts. Does not fire when the host is the sender's own domain |
| R-URL-007 | `@` in URL userinfo (e.g. `https://brand.com@host`) | high | 12 | url, userinfo, realHost | Rare; old basic-auth links |
| R-URL-008 | Look-alike (IDN homograph) link host: a decoded host label mixes Latin with Cyrillic/Greek/Armenian letters (`pаypal`), or every character is an ASCII look-alike (all-Cyrillic `аррӏе`). Skipped for the sender's own organisation (R-IMP-003 covers it) | high | 12 | url, host (xn--), decodedHost, looksLike, reason, brandDomain (when the look-alike matches a protected brand) | Genuine single-script IDNs (`münchen`, Russian or Greek words) do not fire; a mixed-script brand name could |

Credential-lure paths: `/login`, `/signin`, `/sign-in`, `/verify`, `/reset`, `/account/confirm`, `/update-payment`.

### 5.4 Attachments (`attachment`, cap 25)

| ruleId | name | severity | weight | evidence recorded | false-positive notes |
|---|---|---|---|---|---|
| R-ATT-001 | Executable, script, shortcut, or disk image | high | 18 | filename, extension, sha256, sizeBytes | Rare in business mail; IT tooling |
| R-ATT-002 | HTML attachment (.html, .htm) | medium | 10 | filename | Legitimate HTML reports and invoices |
| R-ATT-003 | Archive attachment (.zip) | low | 5 | filename | Routine file sharing |
| R-ATT-004 | Double extension ending in an executable or script | critical | 25 | filename, extensions | Almost none. Example: `invoice.pdf.exe` |
| R-ATT-005 | Macro-enabled Office file (.docm, .xlsm, .pptm, .dotm, .xltm) | high | 15 | filename | Finance teams send macro workbooks. Phase 1 checks extension only, not macro content |
| R-ATT-006 | Email MIME structure could not be fully parsed (`parseStatus` `partial`, or any `parseWarnings`) | high | 12 | parseStatus, warnings, filename (first recovered), matchCount | Rare in normal mail. Fires on very large or malformed MIME (over 1000 parts, a header over 1 MB, or another parser error). Attachment filenames come from a basic scan, so sha256 and size are null |
| R-ATT-007 | Unicode bidi override used to disguise a file name | high | 20 | filename (bidi characters removed), extension, sha256, sizeBytes, matchCount, note | Almost none. A right-to-left override makes `invoice[RLO]fdp.exe` display as `invoiceexe.pdf`. Fires when the original file name held a bidi control (U+202A–202E, U+2066–2069, U+200E/200F, U+061C); the stored name is the cleaned one, flagged `hadBidiOverride: true`. Counts towards MITRE T1566.001 (Spearphishing Attachment, at least medium confidence) |

R-ATT-001 extensions: `.exe .scr .js .vbs .lnk .iso .bat .cmd .ps1 .msi` (`.scr .bat .cmd .ps1 .msi` added to the spec list, configurable).

### 5.5 Social engineering (`socialEngineering`, cap 15)

| ruleId | name | severity | weight | evidence recorded | false-positive notes |
|---|---|---|---|---|---|
| R-SE-001 | Urgency language | low | 3 | matchedPhrases | Common in routine business mail |
| R-SE-002 | Credential-request language | low | 4 | matchedPhrases | Legitimate security notices also say "verify" |
| R-SE-003 | Financial, invoice, or gift-card keywords | low | 4 | matchedPhrases | Invoices and billing notices are routine |
| R-SE-004 | Payment-redirection request | medium | 10 | matchedPhrase, verb, object | Legitimate vendor bank-change notices exist. Justification tells the reader to verify by phone |
| R-SE-005 | Secrecy or bypass instruction | low | 4 | matchedPhrases | Some HR or confidential notices |
| R-SE-006 | Unicode bidi override used to disguise the subject | medium | 6 | field (`subject`), note | Rare. Fires when the raw subject held a bidi control; the stored subject has them removed. No MITRE mapping |

Phrase examples:
- R-SE-001: "urgent", "immediately", "within 24 hours", "account will be suspended", "today"
- R-SE-002: "verify your identity", "enter your password", "confirm your login"
- R-SE-003: "wire", "invoice", "bank details", "gift card", "payment overdue"
- R-SE-004: verb in {update, change, new, modify} plus object in {bank details, account number, IBAN, payment destination}
- R-SE-005: "keep this between us", "do not tell anyone", "don't call to confirm"

Keyword rules alone never exceed 15 points in this category, which keeps legitimate notices low.

---

## 6. Shapes

Rule result (from spec):

```json
{
  "ruleId": "R-SE-001",
  "name": "Urgency language",
  "category": "socialEngineering",
  "severity": "low",
  "weight": 3,
  "evidence": { "matchedPhrases": ["within 24 hours"] },
  "description": "Urgency wording found. Low weight because urgency is common in business mail."
}
```

scoreBreakdown item:

```json
{
  "factorId": "R-SE-001",
  "category": "socialEngineering",
  "source": "rule",
  "label": "Urgency language",
  "pointsRaw": 3,
  "pointsApplied": 3,
  "capApplied": false,
  "justification": "Matched 'within 24 hours'. Low weight: urgency alone is common."
}
```

`source` values: `rule`, `auth`, `threatIntel`, `ai`.
`factorId` values: ruleId (rules), `auth.spf` / `auth.dkim` / `auth.dmarc` / `auth.dkimAlignment` (auth), `ti.<provider>.<indicatorType>` (TI, e.g. `ti.virustotal.url`), `ai.confidence` (AI).

---

## 7. Worked examples

All samples use fictional domains. Points are computed with sections 1-5.

### 7.1 Obvious credential phish (expected Critical)

Sender: display "Microsoft 365 Security", `security@micros0ft.co`. Reply-To `collector@gmail.com`. Return-Path `bounce@mailer-x.net`. Link text "https://www.microsoft.com/security", href `https://micros0ft-login.top/verify?session=...`. Body: "Your account will be suspended within 24 hours. Enter your password to keep access."

| category | factorId | pointsRaw | pointsApplied | capApplied | note |
|---|---|---|---|---|---|
| impersonation | R-IMP-002 | 15 | 15 | false | "micros0ft" normalizes to "microsoft" |
| impersonation | R-IMP-001 | 12 | 10 | true | brand name, non-brand domain. Trimmed to cap 25 |
| headerMismatch | R-HDR-001 | 8 | 8 | false | Reply-To is free-mail |
| headerMismatch | R-HDR-002 | 6 | 6 | false | Return-Path differs |
| url | R-URL-001 | 12 | 12 | false | anchor text vs href |
| url | R-URL-006 | 8 | 8 | false | `/verify` on non-sender host |
| url | R-URL-005 | 4 | 4 | false | `.top` on suspicious list |
| attachment | none | 0 | 0 | false | |
| socialEngineering | R-SE-002 | 4 | 4 | false | "enter your password" |
| socialEngineering | R-SE-001 | 3 | 3 | false | "within 24 hours" |
| authentication | auth.dmarc | 8 | 8 | false | fail |
| authentication | auth.spf | 6 | 6 | false | fail |
| authentication | auth.dkim | 2 | 1 | true | none. Trimmed to cap 15 |
| threatIntel | ti.virustotal.url | 25 | 25 | false | 7 malicious, max of VT and URLhaus |
| threatIntel | ti.virustotal.domain | 18 | 5 | true | 5 malicious. Trimmed to cap 30 |
| aiModifier | ai.confidence | 0 | 0 | false | AI unavailable in this run |

Totals: impersonation 25, headerMismatch 14, url 24, attachment 0, socialEngineering 7, authentication 15, threatIntel 30. Sum 115, clamped to **100, Critical**. With no threat intel at all, the rules and auth alone give 85, which is still Critical, so the band does not depend on TI or AI.

Note: the URL sent to VirusTotal and URLhaus drops the `session` parameter (section 8 privacy rule), so only `micros0ft-login.top/verify` is checked.

### 7.2 Legitimate bank security notification with urgent wording (must stay Low or Moderate)

Sender: "MyBank Security", `alerts@mybank.example`. Return-Path `bounces.mybank.example`. SPF pass, DKIM pass aligned, DMARC pass. Link text and href both `secure.mybank.example`, path `/login`. Body: "URGENT: unusual sign-in detected. Verify your identity within 24 hours."

| category | factorId | pointsRaw | pointsApplied | capApplied | note |
|---|---|---|---|---|---|
| impersonation | none | 0 | 0 | false | From domain is the brand's own domain |
| headerMismatch | none | 0 | 0 | false | Return-Path is the same registrable domain |
| url | none | 0 | 0 | false | anchor matches href. `/login` on sender's own host does not fire R-URL-006 |
| socialEngineering | R-SE-002 | 4 | 4 | false | "verify your identity" |
| socialEngineering | R-SE-001 | 3 | 3 | false | "URGENT", "within 24 hours" |
| authentication | none | 0 | 0 | false | all pass |
| threatIntel | none | 0 | 0 | false | no indicator flagged |

Total 7, **Low**. If the same email added "wire transfer" and "update your bank details", it would rise to about 21 in SE, capped at 15, which is the reason for the SE cap.

### 7.3 BEC wire fraud, no links (expected High)

Sender: display "Rachel Okafor, CFO", `rachel.okafor.cfo@gmail.com`. Reply-To `rachel.okafor.cfo@proton.me`. SPF pass (gmail), DKIM none, DMARC none. No links, no attachments. Body: "Keep this between us. I need an urgent wire transfer today; our bank details changed, please update the vendor account before end of day."

| category | factorId | pointsRaw | pointsApplied | capApplied | note |
|---|---|---|---|---|---|
| impersonation | R-IMP-005 | 15 | 15 | false | CFO title, free-mail sender |
| headerMismatch | R-HDR-001 | 8 | 8 | false | Reply-To differs |
| socialEngineering | R-SE-004 | 10 | 10 | false | "update ... bank details" |
| socialEngineering | R-SE-003 | 4 | 4 | false | "wire transfer" |
| socialEngineering | R-SE-005 | 4 | 1 | true | "keep this between us". Trimmed |
| socialEngineering | R-SE-001 | 3 | 0 | true | "today", "urgent". Trimmed to cap 15 |
| authentication | auth.dkim | 2 | 2 | false | none |
| authentication | auth.dmarc | 2 | 2 | false | none |
| threatIntel | none | 0 | 0 | false | no indicators |

Totals: 15 + 8 + 15 + 4 = **42, High** (band 40-69).

**Honest caveat:** 42 is only 2 points above the High threshold. A weight change of R-SE-004 by 3 points would move this sample to Moderate. R-SE-004 at 10 points is the deciding factor, which is why it is listed for approval in section 10.

---

## 8. Privacy rule for outbound lookups

Before any URL goes to VirusTotal or URLhaus:
- Remove query parameters named `token`, `code`, `auth`, `key`, `session`, `reset`, `password`, or `sig`.
- If a private auth or reset link is detected, send only the domain.
- The same rule applies to domain lookups.

---

## 9. Default lists (configurable in Settings)

**Protected brand domains (default 16, examples to replace with your own):**
`microsoft.com`, `google.com`, `apple.com`, `amazon.com`, `paypal.com`, `netflix.com`, `dropbox.com`, `docusign.com`, `adobe.com`, `linkedin.com`, `facebook.com`, `instagram.com`, `chase.com`, `wellsfargo.com`, `bankofamerica.com`, `dhl.com`

**Suspicious TLDs (default, configurable):**
`tk`, `ml`, `ga`, `cf`, `gq`, `top`, `xyz`, `click`, `icu`, `monster`
Left out on purpose: `zip` and `mov`, which are real TLDs with legitimate use.

**URL shorteners (default):**
`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `buff.ly`, `rebrand.ly`, `cutt.ly`

**Free-mail domains (default):**
`gmail.com`, `outlook.com`, `hotmail.com`, `yahoo.com`, `proton.me`, `protonmail.com`, `icloud.com`, `aol.com`, `gmx.com`, `mail.com`

---

## 10. Decisions for approval

1. **R-SE-004 at 10 points (medium):** it is phrase-based, but it is a payment-change intent signal, not a keyword. The BEC example needs it to reach High.
2. **AI cannot raise a zero score** (section 4).
3. **Skip automatic sender-domain VirusTotal lookups for free-mail domains** (the budget goes to attachments and URLs first).
4. **Macro detection in Phase 1 is extension-only** (R-ATT-005). Content inspection is a later phase.
5. **Default brand, TLD, and shortener lists** (section 9) need your edits before real use.
