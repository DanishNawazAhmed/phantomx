# Phase 3 — Forensics Core: work split and shared interfaces

Repo root: `C:\Users\danis\OpenBot\Shared\PhantomX` (git repo; **Rex commits and pushes, nobody else**).
Read first: `docs/SPEC.md` (Modules A, B, C, G), `docs/phase1/architecture-and-contracts.md` (§2 folder tree, §3.2 Investigation, §3.3 Ioc, §4.2 preview endpoint), `docs/phase1/scoring-and-rules.md` (rule catalogue R-IMP/R-HDR/R-URL/R-ATT/R-SE + default lists), `docs/phase1/threat-model.md`.

## Owners

| Owner | Module | Files (only edit your own) |
|---|---|---|
| Fade | A ingestion + safe preview | `backend/src/services/email/{parseEmail,extractUrls,safePreview}.js`, `backend/src/middleware/upload.js`, `backend/src/validators/investigations.js`, `backend/src/controllers/investigationsController.js` (preview only), `backend/src/routes/investigations.js` |
| Fade | B rule engine | `backend/src/services/detection/**`, `backend/src/config/{brands,scoringDefaults}.js` |
| Ghost | C auth + header forensics | `backend/src/services/email/{authForensics,receivedHops}.js` |
| Timmy | G IOC extraction + export, fixtures | `backend/src/services/ioc/{extractIocs,defang,ipFilters,exportCsv}.js`, `backend/tests/fixtures/*.eml`, `backend/tests/fixtures/README.md` |
| Rex | integration | mounting `/investigations` router in `routes/index.js`, pipeline glue, commit/push |
| Alan | review after merge | security review of the Phase 3 code (read-only + findings) |

Tests go in `backend/tests/unit/<area>/*.test.js` (e.g. `unit/email/`, `unit/detection/`, `unit/ioc/`). Run with `npm test` inside `backend/` (Node is at `C:\Users\danis\AppData\Local\Programs\nodejs`). All existing 34 tests must keep passing.

Rules for everyone: Node ESM (`import`/`export`), no new npm packages without asking Rex (installed: mailparser, multer, zod, express, mongoose …), pure functions where possible, never write email bodies/attachments to disk, never call external networks (no DNS, no HTTP) in Phase 3, synthetic data only (no real mailbox data, no real people), no secrets in code.

## Shared shapes (code against these; do not change without telling Rex)

### `parseEmail(input, { maxBytes }) → Promise<ParsedEmail>` (Fade, `services/email/parseEmail.js`)
`input` is a `Buffer` (upload / mailbox) or `string` (pasted). Body-only paste (no header block) must still parse. Throws `HttpError` 400 `INVALID_EMAIL` for empty / binary / over-size input (use `utils/httpError.js`). Malformed MIME never crashes: return what can be parsed.

```js
ParsedEmail = {
  subject: String|null, messageId: String|null, date: Date|null,
  from:       { name, address, domain } | null,      // domain lowercased, punycode kept as-is (xn--…)
  to:         [{ name, address }],
  replyTo:    { name, address, domain } | null,
  returnPath: { address, domain } | null,
  textBody: String,                                   // html-to-text fallback if only HTML; truncated to 200 000
  htmlBody: String|null,                              // raw, truncated to 500 000; never rendered server-side
  urls: [{ href, displayText, domain, mismatch, source: 'text'|'html' }],   // mismatch = visible text looks like a URL/domain different from href domain
  attachments: [{ filename, contentType, size, sha256 }],                  // sha256 computed in memory; content NOT kept
  sizeBytes: Number,
  headers: { raw: [{ key, value }] },                 // every header, original order, keys lowercased, repeated keys kept (multiple Received)
  parseStatus: 'complete'|'partial',                  // 'partial' = mailparser failed and the fallback parser was used (added after Alan's review, F1)
  parseWarnings: [String]                             // e.g. 'mime_child_limit_exceeded', 'header_too_large'; [] when complete
}
```

### `analyzeAuth(parsed) → { authResults, receivedHops }` (Ghost, `services/email/authForensics.js`)
Uses only `parsed.headers.raw`, `from`, `returnPath`, `replyTo`. Matches architecture §3.2 exactly:
```js
authResults = {
  spf:   { result, domain, evidence },                // result ∈ pass|fail|softfail|neutral|none|unknown
  dkim:  [{ result, domain, selector, evidence }],     // from Authentication-Results + DKIM-Signature d=/s=
  dmarc: { result, policy, evidence },
  alignment: { returnPathAligned, dkimAligned, replyToAligned },   // Boolean|null (null = not enough data); organisational-domain compare
  disclaimer: 'Header-Observed (Unverified Independently)'
}
receivedHops = [{ index, from, by, ip, date, raw }]    // index 0 = closest to recipient (top header); ip = first IPv4 in the hop or null
```
No header evidence → `none`/`unknown`, never `pass`. `evidence` = the exact header snippet used (truncated to 500 chars).

### `runRules(parsed, auth, options?) → RuleResult[]` (Fade, `services/detection/runRules.js`)
`auth` = output of `analyzeAuth`. `options = { brands?, ruleWeights? }` (per-user overrides from `User.settings.scoring.ruleWeights`).
```js
RuleResult = { ruleId, name, category, severity, weight, evidence, description }
// category ∈ impersonation|headerMismatch|url|attachment|socialEngineering ; severity ∈ low|medium|high|critical
```
Only fired rules are returned. Rule IDs, weights and categories exactly as in `scoring-and-rules.md`. Keyword-only rules carry low weight (false-positive guardrail).

### `extractIocs(parsed, auth) → IocCandidate[]` (Timmy, `services/ioc/extractIocs.js`)
```js
IocCandidate = { value, defangedValue, type, sourceLocation, reputationStatus: 'not_checked', confidence, evidence }
// type ∈ url|domain|ipv4|email|filename|sha256
// sourceLocation ∈ header|body_text|body_html|attachment|received_hop|reply_to|return_path|from
```
Deduplicate on `(type, value)` keeping the first source. Private/reserved IPv4 excluded (10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 100.64/10, 0/8 + 224/4 and 255.255.255.255). Ordinary sender/recipient addresses are recorded but never flagged.
Also export: `defang(value, type)` / `refang(value)` (`hxxp://`, `[.]`, `[@]`), `isPublicIPv4(ip)` (Phase 4 TI reuses it), `toCsv(iocs, { defanged })` with formula-injection neutralisation (cells starting `= + - @`, tab, CR, LF → prefixed with `'`; since Phase 8 also full-width forms, small-form variants via NFKC, and the same characters after leading whitespace/format characters such as NBSP, U+3000, ZWNJ; bidi controls removed from every cell).

### Fixtures (Timmy, `backend/tests/fixtures/`)
Synthetic `.eml` only, example domains (`example.com`, `example.net`, `.test`, typo-squats of the 16 protected brands are fine as text). Needed: `phish-credential.eml`, `phish-attachment.eml`, `bec-wire.eml`, `legit-bank-alert.eml`, `legit-newsletter.eml`, `malformed.eml`, `html-only.eml`, `injection.eml` (prompt-injection text + `<script>`/tracking pixel). `README.md` lists for each fixture the expected auth results, the rule IDs that should fire, and the expected IOCs, so every owner can assert against them. Others: until fixtures exist, use inline strings in your tests.

### Preview endpoint (Fade)
`POST /api/investigations/preview` — `requireAuth`, `makeLimiter('preview')`, multipart field `file` (`.eml`, multer memoryStorage, limit `env.MAX_EML_BYTES`) **or** JSON `{ rawEmail }` (Zod, max `MAX_EML_BYTES` chars). Response exactly as architecture §4.2. Nothing saved, no external calls. Rex mounts the router.
