# Phase 8 Lane D: Security Bug Bash Findings

Author: Alan (Lane D). Date: 2026-12-17. Scope: backend (`backend/src`), frontend (`frontend/src`), `vercel.json`, `api/index.js`, `npm audit` for both packages.
Method: code review plus live attacks against my own dev server (`PORT=5020 node scripts/devMemory.js`, in-memory Mongo, all optional integrations off). Fake users only (`*@example.test`), synthetic emails only. No code was edited. Probe scripts stayed outside the repo.

Line numbers are from the tree on 2026-12-17. Fade and Gemini were editing in parallel, so a line may have moved slightly.

## Summary

| ID | Severity | Title |
|----|----------|-------|
| D-01 | **High** (only if the config is copied) | `.env.example` JWT secret placeholder passes validation, and user ids can be guessed, so every account can be taken over |
| D-02 | **Medium** (only if the config is copied) | `NODE_ENV` other than `production` (the `.env.example` default) leaks stack traces and moves rate limits to per-instance memory |
| D-03 | **Medium** | Bidi/RLO characters are stored and shown in the subject, attachment filenames, IOC values, CSV and display name, so `invoice‮fdp.exe` displays as `invoiceexe.pdf` |
| D-04 | Low | `X-Forwarded-For` spoofing bypasses every IP-keyed limiter when not behind an overwriting proxy, and there is no per-account login throttle |
| D-05 | Low | Fabricated `twitter.com` IOCs: mailparser turns `@word` in text parts into links |
| D-06 | Low | Account enumeration on register (`409 EMAIL_TAKEN`) |
| D-07 | Low | Authenticated JSON responses have no `Cache-Control: no-store` |
| D-08 | Low | No server-side logout or token revocation; JWT has no `iss`/`aud` |
| D-09 | Low | No per-user storage quota (about 700 KB per investigation) |
| D-10 | Low | `/api/health` has no rate limit, reveals DB state and version, and triggers `connectDb` on Vercel |
| D-11 | Info | bcrypt silently ignores bytes past 72; passwords are allowed up to 128 |
| D-12 | Info | Malformed `From:` header splits into an odd name/address pair (data integrity only) |
| D-13 | Info | Header and CSP inconsistencies between the API (helmet defaults) and the SPA (`vercel.json`) |
| D-14 | Info | CSV formula neutralizer: edge characters |
| D-15 | Info | `Authorization` scheme match is case-sensitive |
| D-16 | Info | `npm audit`: frontend react-router advisories (triaged below) |

Nothing Critical was found. No IDOR, NoSQL injection, mass assignment, JWT algorithm confusion, XSS sink, CSV injection or PDF injection was exploitable. See "Checked and OK" at the end.

---

## D-01 High (conditional): placeholder JWT secret is accepted, and ObjectIds are predictable

- **Where:**
  - `backend/src/config/env.js:51`: `JWT_SECRET: z.string().min(32, ...)`. Length is the only check.
  - `backend/.env.example:5`: the placeholder is 55 characters, so it passes.
  - `backend/src/middleware/requireAuth.js:10,21`: tokens are HS256 `{ sub }`, and the only check on `sub` is that the user exists.
- **Why it matters:**
  - The repo is public, so anyone who deploys with the placeholder secret (for example by pasting `.env.example` into Vercel env vars) lets anyone mint valid tokens.
  - The `sub` claim is a Mongo ObjectId. These are sequential: two users registered back to back got `6b22e9b4 7899c3c1b2 354b5d` and `6b22e9b5 7899c3c1b2 354b5e` (same process-random part, timestamp +1 s, counter +1).
  - So an attacker registers, reads their own id from `/api/auth/me`, and forges tokens for nearby ids, which takes over every account.
- **Repro (synthetic):**
  1. Start the backend with `JWT_SECRET` set to the `.env.example` value.
  2. Register `x@example.test` and read `id`.
  3. `jwt.sign({ sub: <id with counter-1 and timestamp-k> }, '<placeholder>', { algorithm: 'HS256' })`.
  4. `GET /api/auth/me` returns 200 as another user.
- **Fix:**
  - In `env.js`, reject known placeholders: anything containing `change-me`, `example`, `secret` or `placeholder`, plus a denylist of the exact `.env.example` value.
  - In production, require high entropy, for example at least 32 bytes and a base64/hex form. Also require at least 20 distinct characters.
  - Change `.env.example` to an obviously invalid value (empty, or `REPLACE_ME`) that fails validation.
  - Optional: add `iss`/`aud` claims (see D-08).
- **Test idea:**
  - Unit: `loadEnv({ JWT_SECRET: <.env.example value> })` throws.
  - Unit: a 40-character string of one repeated character throws in production.
  - Unit: a 48-byte random base64 secret passes.

## D-02 Medium (conditional): a non-production `NODE_ENV` turns on stack traces and in-memory rate limits

- **Where:**
  - `backend/src/middleware/errorHandler.js:43`: `if (!isProduction && status >= 500 && err?.stack) body.error.stack = err.stack;`
  - `backend/src/middleware/rateLimiters.js:65`: `store: env.isProduction ? new MongoRateLimitStore(...) : undefined`
  - `backend/src/config/env.js:48,88`: `NODE_ENV` defaults to `development`, and `isProduction` means exactly `production`.
  - `backend/.env.example:1`: `NODE_ENV=development`
- **Why it matters:**
  - Vercel normally sets `NODE_ENV=production`. But if the project's env vars are copied from `.env.example`, or a preview environment sets `development`, two things happen:
    - Any 500 returns the full stack (file paths under `/var/task/backend/...`, library versions, and for Mongoose errors, query shape). DB-down is a reliable trigger: `api/index.js:13-16` swallows `connectDb` failures and data routes then throw buffering-timeout 500s.
    - Every serverless instance keeps its own limiter counters, so the auth (10/15 min) and investigate limits multiply by the instance count and reset on cold start.
- **Repro:**
  1. Run with `NODE_ENV=development` and a bad `MONGODB_URI`.
  2. Log in with any credentials (synthetic).
  3. The 500 body contains `error.stack`.
- **Fix:**
  - Expose stacks only when `NODE_ENV === 'development' && !process.env.VERCEL`. Better: use an explicit `EXPOSE_ERROR_STACK=true` opt-in that defaults to off.
  - Choose the limiter store by "is MongoDB configured / running on Vercel" (`process.env.VERCEL`), not by `NODE_ENV`.
  - Change `.env.example` to note "set NODE_ENV=production on any deploy". Optionally, `env.js` could refuse `development` when `VERCEL_ENV` is set.
- **Test idea:**
  - Integration: with `NODE_ENV=development` and `VERCEL=1`, a forced 500 has no `stack`.
  - Unit: `makeLimiter` uses the Mongo store when `VERCEL=1`.

## D-03 Medium: bidi/RLO characters survive into stored data, UI, IOCs and CSV

- **Where:**
  - The stored pipeline output keeps them: `backend/src/services/email/parseEmail.js:218-226` (`attachmentInfo` keeps `a.filename` raw) and `:319` (subject raw).
  - Only the preview strips them (`backend/src/services/email/safePreview.js:11-15`). The PDF (`renderPdf.js` STRIP) and AI prompts (`ai/prompts.js` INVISIBLE) strip them too.
  - Frontend: only `frontend/src/components/mailbox/TriageTable.jsx:14,95,98` uses `stripBidi`/`<bdi>`. These render raw:
    - `components/investigation/sections.jsx:199` (attachments)
    - `components/gemini/ReportPreview.jsx:75,93`
    - `pages/History.jsx:108`, `pages/Dashboard.jsx:128`, `pages/InvestigationDetail.jsx:71`, `pages/Assistant.jsx:117`
    - `pages/IocExplorer.jsx:21-22` (IOC value)
  - Register `displayName` also accepts U+202E (`backend/src/validators/auth.js:11`).
  - Detection does not flag an RLO in an attachment name as a signal (grep for bidi/RTLO in `services/detection` finds nothing).
- **Why it matters:**
  - This is the classic RTLO trick: `invoice<U+202E>fdp.exe` displays as `invoiceexe.pdf`. Hostile senders control these fields, and analysts read them in exactly the views listed above.
  - A phishing analyser that shows the disguised name helps the attacker. The CSV export carries the raw character into Excel/SIEM too: I saw `...<U+202E>fdp.exe` in `GET /api/iocs/export`.
- **Repro:**
  1. Upload an .eml with `Content-Disposition: attachment; filename="invoice\u202Efdp.exe"` and `Subject: report \u202Egnp.exe`.
  2. `GET /api/investigations/:id` keeps U+202E in `email.subject`, `attachments[].filename` and the filename IOC.
  3. The detail and IOC pages show the reversed text.
- **Fix:**
  - Normalise once at the pipeline edge: strip `[\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]` from subject, display names, filenames and IOC values before storing. Reuse `sanitizeText` from `safePreview.js`.
  - Keep a boolean such as `attachments[].hadBidiOverride` and add a detection signal ("attachment name uses a right-to-left override", high weight).
  - Frontend defence in depth: wrap user/email strings in `<bdi>` and use a shared `stripBidi` helper (it already exists in TriageTable).
  - CSV: strip the same set in `neutralizeCell`.
- **Test idea:**
  - Unit: `parseEmail` with an RLO filename gives a stored filename with no U+202E and `hadBidiOverride: true`.
  - Detection: the signal fires.
  - `exportCsv`: the output has no U+202E.
  - Frontend: the attachment table renders `invoicefdp.exe` (no override).

## D-04 Low: `X-Forwarded-For` spoofing bypasses IP-keyed limiters off-Vercel; no per-account lockout

- **Where:**
  - `backend/src/app.js:18`: `trust proxy 1`.
  - `backend/src/middleware/rateLimiters.js:55`: anonymous key `ip:${ipKeyGenerator(req.ip)}`.
  - `backend/src/routes/index.js:17`: the general limiter runs before auth, so it is always keyed by IP.
  - `backend/src/routes/auth.js`: login and register are keyed only by IP.
- **Live result on :5020:**
  - 12 bad logins with a fixed `X-Forwarded-For` gave `401×10`, then `429`.
  - With a rotating `X-Forwarded-For` there were 12× `401` and no `429`.
  - I also registered unlimited accounts by rotating the header.
- **Impact:**
  - On Vercel the edge overwrites `X-Forwarded-For`, so `trust proxy 1` is correct there.
  - Any direct exposure (local `npm start` on a LAN, Render/Docker without a proxy, or `vercel dev`) lets anyone brute force without limit.
  - Even on Vercel, a botnet with many IPs can spray one account, because there is no per-account counter.
- **Fix:**
  - Add a per-account login limiter keyed by the normalised email: for example 5 failures per 15 min, then 429 with Retry-After, and the same generic message for unknown emails.
  - Make `trust proxy` configurable (`TRUST_PROXY` env, default `1` on Vercel via `process.env.VERCEL`, else `false`).
- **Test idea:**
  - Integration: 6 failed logins for the same email with 6 different `X-Forwarded-For` values: the 6th is 429.
  - With `TRUST_PROXY=false`, a rotating XFF still hits 429 at 11.

## D-05 Low: fabricated `twitter.com` IOCs from `@mentions`

- **Where:**
  - `backend/src/services/email/parseEmail.js:288`: `simpleParser(buf)` is called without `skipTextLinks`.
  - mailparser merges inline text parts into `html` as `textAsHtml` and linkifies `@handle` to `https://twitter.com/handle` (`node_modules/mailparser/dist/cjs/mail-parser.js:77-84`).
  - `extractUrls` / `services/ioc/extractIocs.js:316-331` (`fromLinks`) then record these as "Link in the HTML body".
- **Live result:**
  - A plain-text body containing `@SUM(1)` produced the IOCs `https://twitter.com/SUM` and `twitter.com` with evidence `Link in the HTML body (text: "@SUM")`.
  - Text-part URLs are also mislabelled as `body_html` when a message has both text and HTML parts.
- **Impact:**
  - False IOCs in reports, CSV and SIEM exports.
  - Attacker-steered TI lookups (with consent) spend VT/URLhaus quota on `twitter.com/...` URLs.
  - It adds noise next to real links.
- **Fix:**
  - `simpleParser(buf, { skipTextLinks: true })`. Ideally also `skipTextToHtml: true`, keeping the real `html` only, so text URLs come from `textBody` with source `text`.
  - Then check that `htmlBody` falls back to `null` when the message has no HTML part.
- **Test idea:** a multipart/mixed message with text `ping @alice` plus an HTML part yields no `twitter.com` IOC, and the HTML IOCs are unchanged.

## D-06 Low: account enumeration on register

- **Where:** `backend/src/controllers/authController.js:14,20`: `409 EMAIL_TAKEN`. Login is correctly timing-equalised (`:29`, `DUMMY_HASH`).
- **Repro:** registering `alice@example.test` twice gives `409 {"code":"EMAIL_TAKEN"}`.
- **Fix:**
  - For a portfolio app this is acceptable UX. If you want to close it, return the same 201-style "check your inbox" response (that needs an email-verification flow).
  - At minimum, keep the register limiter tight and per-IP plus per-email (D-04).
- **Test idea:** none needed unless the flow changes. Document it as accepted risk.

## D-07 Low: no `Cache-Control: no-store` on authenticated JSON

- **Where:**
  - `backend/src/app.js` has no global header.
  - Only these set `no-store`: `iocsController.js:70`, `reportsController.js:94,107` and the mailbox controller.
  - Seen live: `GET /api/auth/me`, `GET /api/investigations/:id` and assistant messages return an ETag and no `Cache-Control`.
- **Impact:** a browser may keep sensitive email content (bodies, headers, AI analysis) in its disk cache or back/forward cache on a shared analyst machine after logout. Shared caches are mostly protected because the requests carry `Authorization`.
- **Fix:** in `app.js`, before the routers: `app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });`. Optionally `app.set('etag', false)` for the API.
- **Test idea:** supertest: `GET /api/auth/me` with a token has `cache-control: no-store`.

## D-08 Low: no server-side logout or revocation; no `iss`/`aud`

- **Where:**
  - `backend/src/middleware/requireAuth.js:10`: payload is `{ sub, iat, exp }`, `exp` = `JWT_EXPIRES_IN` (2 h).
  - Logout is client-side only (the token lives in sessionStorage).
- **Impact:** a stolen token (XSS elsewhere, shoulder-surfing, a leaked HAR file) stays valid for up to 2 h, and deleting the user's session does not help.
- **Fix:**
  - Add `tokenVersion` to `User`, put `tv` in the JWT and compare it in `requireAuth`. `POST /api/auth/logout` (and a future password change) increments it.
  - Add `issuer: 'phantomx'` and `audience: 'phantomx-api'` when signing and verifying.
- **Test idea:** after logout, the old token gives 401. A token with the wrong `aud` gives 401.

## D-09 Low: no per-user storage quota

- **Where:**
  - `backend/src/models/Investigation.js:22-23` stores `textBody` (200 k) and `htmlBody` (500 k) per investigation.
  - The investigate limiter allows 20 per 15 min per user, there is no account cap, and registration is per-IP only (D-04).
- **Impact:** one user can write about 1.3 GB/day; a few accounts can fill an Atlas free tier (512 MB) and take the app down for everyone. Assistant turns (2000 chars, 30/15 min) also have no cap.
- **Fix:**
  - Add a per-user cap (for example 500 investigations, or a total byte budget). When over it, return `409 QUOTA_EXCEEDED` or auto-prune the oldest.
  - Optionally keep only the first 100 KB of `htmlBody` for display.
- **Test idea:** create N+1 investigations with a small quota env and expect 409 on the last one.

## D-10 Low: `/api/health` has no limiter and reveals details

- **Where:**
  - `backend/src/routes/index.js:16-17`: health is mounted before `makeLimiter('general')`.
  - `backend/src/controllers/healthController.js:5` returns `db` and `version`.
  - `api/index.js:13` runs `connectDb` on every request.
- **Impact:** small info leak (version for fingerprinting, live DB status for timing an attack). On Vercel an unlimited endpoint that retries the DB connection can be used to burn function invocations and Atlas connections.
- **Fix:** move health after the general limiter (or give it its own generous limiter), and drop `version` (or show it only when authenticated).
- **Test idea:** 301 rapid `GET /api/health` → 429. The response has no `version` key.

## D-11 Info: bcrypt 72-byte truncation

- **Where:** `backend/src/validators/auth.js:6-10` allows up to 128 characters, and `authController.js:15` uses bcryptjs.
- **Impact:** characters past 72 bytes are ignored, so two long passwords that share their first 72 bytes are the same password. Multi-byte UTF-8 makes this happen sooner. This is low risk.
- **Fix:** cap the password at 72 bytes (`Buffer.byteLength(v) <= 72`) with a clear message, or pre-hash with SHA-256 before bcrypt.
- **Test idea:** a 73-byte password is rejected with a validation error.

## D-12 Info: odd parsing of a malformed `From:` header

- **Live result:** `From: "Evil <img src=x onerror=alert(1)>" <=cmd|' /C calc'!A0@evil.example.test>` was stored as name `Evil <img src=x onerror=alert(1)> =cmd|' /C` and address `calc'!a0@evil.example.test`.
- **Impact:** data integrity only. React escapes it, so there is no XSS, and the CSV is quoted and neutralised. The sender domain is still correct. Analysts may see a misleading name.
- **Fix (optional):** when the parsed address local part contains quotes or `!`, add a parse warning ("malformed From header") and a small detection signal.
- **Test idea:** parse this header and expect a `parseWarnings` entry.

## D-13 Info: header/CSP gaps between the API and the SPA

- The API uses helmet defaults (`app.js:19`): CSP `frame-ancestors 'self'`, `X-Frame-Options: SAMEORIGIN`. The SPA uses `frame-ancestors 'none'` (`vercel.json:20`). The JSON API should be `default-src 'none'; frame-ancestors 'none'`.
- The SPA `style-src 'self' 'unsafe-inline'` is needed by recharts/Tailwind runtime styles. It is acceptable; review it once a nonce option exists.
- The SPA headers in `vercel.json` apply only to non-`/api` paths (correct, because helmet covers `/api`).
- **Fix:** `helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } }, frameguard: { action: 'deny' } })`.
- **Test idea:** `GET /api/health` has `content-security-policy` containing `frame-ancestors 'none'` and `x-frame-options: DENY`.

## D-14 Info: CSV neutralizer edge characters

- **Where:** `backend/src/services/ioc/exportCsv.js:31-39`. It prefixes `'` for leading `= + - @ \t \r` and quotes every cell, which follows OWASP guidance and is safe in Excel and LibreOffice.
- **Not covered:**
  - leading full-width `＝` / `＋` (some locales auto-convert)
  - leading `\n` inside a quoted cell
  - bidi characters (D-03)
- **Fix:** extend the first-character set with `\uFF1D \uFF0B \uFF0D \uFF20 \n`, and strip bidi characters.
- **Test idea:** `neutralizeCell('\uFF1D1+1')` starts with `'`.

## D-15 Info: case-sensitive `Bearer`

- **Where:** `backend/src/middleware/requireAuth.js:16` uses `/^Bearer .../`. RFC 7235 says the scheme is case-insensitive, and `bearer xyz` gets 401.
- **Impact:** none for security. Some clients will break.
- **Fix:** use the `/i` flag on the scheme only.

## D-16 Info: npm audit triage

- **Backend:** `npm audit` reports **0 vulnerabilities**.
- **Frontend:** 2 entries, `react-router` (high, transitive) and `react-router-dom` (moderate, direct), range 6.0.0–7.18.2, fixed in 7.18.8 (semver-major).

| Advisory | What | Applies to PhantomX? |
|----------|------|----------------------|
| GHSA-wrjc-x8rr-h8h6 | Open redirect via backslash in `<Link>`/`useNavigate` paths | **Low.** The only navigate with dynamic input is Login `from`, which comes from `location.state` (not URL-controllable) and is checked. No user-supplied `to=`. |
| GHSA-337j-9hxr-rhxg | SSR `deserializeErrors` constructor injection | **No.** Client-only SPA, no SSR/hydration of errors. |
| GHSA-7m2v-44vx-v55w | Tab character bypasses `redirect()` checks | **No.** No data-router loaders or `redirect()`. |
| GHSA-x8j4-g9rr-8j87 | `matchPath` ReDoS with trailing slash | **Low.** Patterns are static, and the client-side cost is the attacker's own tab. |

- **Recommendation:** schedule the move to react-router 7.18.8+ (the v6→v7 API is largely compatible with future flags), or a patched 6.x if one is published. It is not urgent. Rule respected: no packages were changed in this lane.

---

## Checked and OK (live unless noted)

- **JWT:** `alg:none` → 401. HS256 is pinned (`requireAuth.js:21`). An expired or garbage token → 401. `sub` is checked with `User.exists`. The payload carries no PII.
- **IDOR:** user B got **404** on every route using user A's ids:
  - investigations: GET, DELETE, `PUT /:id/feedback`
  - assistant: GET, POST, DELETE
  - `POST /reports`, plus reports GET `/:id`, `/:id/pdf` and `/:id/json`
  - `GET /iocs` and `/iocs/export?investigationId=<A's>` returned empty
  - All controllers scope by `userId`. The mailbox routes were checked by code review (they return 503 with features off) and are scoped by `userId` with `objectId` params.
- **NoSQL / operator injection:**
  - `{"email":{"$gt":""}}` on login → 400, and `rawEmail: {$gt:""}` → 400. Strict Zod is used everywhere.
  - Mongoose `sanitizeFilter` is on. `q` searches are regex-escaped and wrapped in `mongoose.trusted`. The aggregate `$regex` in `threatIntelController.js` uses an escaped string.
- **Mass assignment:**
  - `settings`/`role` on register → 400 (strict).
  - `__proto__`/`constructor` keys in scoring → 400.
  - `persistResult` drops `userId`/`incidentId`/`feedback`/`_id`.
- **XSS:**
  - No `dangerouslySetInnerHTML`/`innerHTML` anywhere in `frontend/src`. All email, AI, report and feedback text renders through React escaping. Subject `<script>`, filename `<img onerror>` and display name `<b>` rendered as text.
  - The HTML preview goes through DOMPurify (`lib/sanitizeEmailHtml.js`: links defanged to titles, remote images and `url()` styles dropped) inside `iframe sandbox=""` with a meta CSP.
  - The only dynamic `href` (`sections.jsx:303` MITRE link) is built from a strict technique-id regex.
  - The Gmail auth URL is checked by origin (`ConnectPanel.jsx:15`).
  - Assistant and AI output is plain text, validated by Zod, with untrusted blocks delimited and neutralised (`services/ai/assistant.js`).
- **CSV injection:** every cell is quoted and formula-prefixed. The export sets `no-store` and `nosniff`.
- **PDF injection:** `renderPdf.js` strips control, bidi and invisible characters, keeps Latin-1 only, and never creates link annotations from email text. The filename is limited to `[A-Z0-9-]`.
- **Uploads / malformed MIME (live, `/investigations/preview`):**

| Probe | Result |
|-------|--------|
| 5 MB + 10 bytes | 413 |
| Wrong extension | 400 |
| Wrong MIME type | 400 |
| Two files | 400 |
| Wrong field name | 400 |
| 11 fields | 400 |
| 2 MB field | 400 |
| 20 000 form parts | 400 (fast) |
| Truncated multipart, no boundary | 400, no echo |
| `../../x.eml` filename | accepted, name never used for paths (memory storage) |
| 3000-level nested MIME | 200 in 65 ms |
| 40 000 attachments | 200 in 157 ms |
| 60 000 headers | 200 in 72 ms |
| 120 000 links (4.5 MB) | 200 in 0.8 s |
| 1.2 M mentions | 200 in 0.9 s |

  - `/api/health` latency stayed at 3 ms during the heavy parse, so the event loop was not blocked.
- **Large JSON:** only `/api/investigations(/preview)` accepts more than 100 kb, and only after `requireAuth` and the limiter (`app.js:10,32-33`).
- **CORS:** a preflight from `https://evil.example.test` gets no `Access-Control-Allow-Origin`, and `Origin: null` is rejected. The allowed origin is echoed exactly. No credentials mode is needed (bearer token).
- **Threat-intel privacy:** the global cache's `cached` flag and foreign `checkedAt` are removed from the investigation, list and report DTOs (`investigationsController.js:41-45`, `threatIntelController.js:71-79`, `buildReport.js:211`). Private, reserved and documentation indicators are refused before any provider call. A residual timing side channel exists (a cache hit answers faster), which is acceptable.
- **Settings:** `/api/settings/integrations` returns only flags and env var *names*, never values.
- **Error handling:** unknown route → generic 404 JSON. Malformed JSON → generic 400. `CastError` → 404. Multer messages are fixed strings, with no stack in production mode.
- **vercel.json / api/index.js:**
  - `npm ci` for both packages. The SPA has a strict CSP, HSTS, nosniff, `Referrer-Policy: no-referrer`, a Permissions-Policy and `frame-ancestors 'none'`.
  - The function is limited to 60 s. The app instance is cached, and a DB failure is logged with the message only. See D-02 for the stack exposure if `NODE_ENV` is wrong.

## Not covered (needs live keys or a deployed URL)

- Gemini, VirusTotal, URLhaus, AbuseIPDB and Gmail OAuth/IMAP paths were reviewed in code only: the features were off locally and no real keys were used.
- I did not test real Vercel edge behaviour (XFF overwrite, header merge). Check it on a preview deploy with `curl -H 'X-Forwarded-For: 1.2.3.4'` against a debug-free endpoint, and confirm the limiter still counts per real IP.
