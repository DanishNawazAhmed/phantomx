# Phase 8 Lane C: end-to-end QA report

Date: 2026-12-17. Author: Mark (Lane C). Scope: the backend API through the real Express app.

**Result: all e2e cases pass. Two cases are `it.skip` for reported bugs (QA-2, QA-3). No high or medium bugs found.**

## 1. What ran

The tests use the real app (`createApp()`), the real investigation pipeline and mongodb-memory-server. There are no API keys and no network: every test blocks `fetch` and asserts zero calls. Gmail, IMAP and DNS use the fakes in `tests/helpers/mailboxFakes.js`. All data is synthetic.

| File | What it covers | Pass | Skip |
|---|---|---|---|
| `backend/tests/e2e/fixtures.e2e.test.js` | All 8 fixtures run register → preview → investigate (consent false) → get → feedback → IOC list + CSV/JSON export → report create/get/JSON/PDF → assistant (unavailable) → delete. It then checks the cascades: reports, chat and IOCs are gone, and the GETs return 404. One more case uploads with consent true and no keys: the result is `partial`, AI and TI show `unconfigured`, and the assistant says "Gemini is not configured" | 9 | 0 |
| `backend/tests/e2e/contract.e2e.test.js` | §4 shapes for health, auth, me, list, reports, threat intel, metrics, settings and mailbox status. Also the error envelope and codes, input validation (400/413), strict empty queries (Phase 8 A2), a 404 for another user on every `:id` route, export defanging, and the auth rate limit (429) | 15 | 2 |
| `backend/tests/e2e/mailbox.e2e.test.js` | **IMAP:** the 8 fixtures form the fake inbox. Connect → sync (read-only, 8 synced) → list (sorted by risk, phish first) → Deep Investigate (201, then 200 on repeat, other user 404) → report + IOCs → delete the investigation (the triage row is unlinked) → disconnect (only this user's data is removed). **Gmail:** auth-url → callback → confirm → sync → Deep Investigate → disconnect, with the token revoked | 2 | 0 |
| `backend/tests/e2e/_e2e.js` | Shared helpers (not a test file) | – | – |

Totals:
- **e2e:** 3 files, 26 passed, 2 skipped.
- **Full backend suite** (`npx vitest run`, which includes Fade's parallel A-lane edits as on disk today): 65 files, 1111 passed, 3 skipped, 0 failed.

Results per fixture (consent false; all completed):

| Fixture | Level (score) | Rules | SPF / DKIM / DMARC | IOCs |
|---|---|---|---|---|
| phish-credential | critical (86) | R-IMP-001/002, R-HDR-001/002, R-URL-001/002/005/006, R-SE-001/002 | fail / none / fail | 12 |
| phish-attachment | high (47) | R-ATT-001/002/004, R-SE-001/003 | softfail / fail / fail | 9 |
| bec-wire | high (42) | R-IMP-005, R-HDR-001, R-SE-001/003/004/005 | pass / none / none | 7 |
| legit-bank-alert | low (7) | R-SE-001/002 | pass / pass / pass | 9 |
| legit-newsletter | low (0) | – | pass / pass / pass | 12 |
| malformed | low (0) | – | unknown / – / unknown | 6 |
| html-only | high (44) | R-IMP-001, R-URL-001/003/004/006/007, R-SE-001 | neutral / none / none | 11 |
| injection | low (15) | R-URL-006, R-SE-001/002 | pass / pass / pass | 12 |

The tests assert the level, the exact rule set, auth and the IOC count, but not the exact score, so weight tuning does not break them.

## 2. Bugs

| ID | Severity | Where | Summary |
|---|---|---|---|
| QA-2 | Low | `backend/src/middleware/errorHandler.js:43` | Stack traces with absolute server paths are returned in 5xx bodies outside production, including for expected errors |
| QA-3 | Low | `backend/src/routes/index.js:16` | `/health` still accepts any query string, although the contract lists it for the A2 strict query |
| QA-4 | Low | `errorHandler.js:12`, `investigationsController.js:63` | Two different generic 500 codes: `INTERNAL` and `INTERNAL_ERROR` |
| QA-1 | Low (doc) | `docs/phase1/architecture-and-contracts.md:321` | The §4 error code list is incomplete |
| QA-5 | Low (doc) | `architecture-and-contracts.md:325, 410, 413` | §4 and §4.8 are stale after Phase 7 and Phase 8 A2 |
| QA-6 | Info | `POST /api/investigations` | `externalLookupConsent` is optional and defaults to false |
| QA-7 | Info | various | Response fields that the contract does not list |
| QA-8 | Info | `backend/src/services/threat-intelligence/budget.js:132, 194–195, 208–209` | With consent, the domain of a phishing link is not looked up on its own |

### QA-2: stack trace in 5xx bodies outside production (low)
- **Repro:**
  1. Run with `NODE_ENV` set to anything other than production, and without mailbox keys.
  2. Call `POST /api/mailbox/sync` with a valid Bearer token and the body `{"folder":"INBOX"}`.
  3. The response is `503 {"error":{"code":"UNCONFIGURED","message":"…","stack":"HttpError: Mailbox integration is not configured on the server\n    at unconfigured (C:/Users/…/backend/src/controllers/mailboxController.js:22:28)…"}}`.
- **Impact:**
  - The stack reveals the server's file paths. This is dev-only by design, and the contract only promises "never in production".
  - It does reach any non-production deployment, such as a Vercel preview without `NODE_ENV=production`.
  - It also covers expected HttpErrors (503 UNCONFIGURED, 502 MAILBOX_UNAVAILABLE), where a stack adds no value.
- **Suggested fix:** attach the stack only to errors that are not an `HttpError`, and make sure `NODE_ENV=production` is set on every Vercel environment.
- **Test:** `contract.e2e.test.js`, "QA-2: an expected 5xx HttpError body carries no stack trace outside production" (`it.skip`).

### QA-3: `/health` ignores unknown query parameters (low)
- **Repro:** `GET /api/health?anything=1` returns 200. Every other route without a query schema now returns 400.
- **Cause:** `routes/index.js:16` mounts `health` without `noQuery`. Contract §4 (line 325) names `/health` among the routes due for a strict empty query in Phase 8.
- **Impact:** almost none, since the route is public and read-only. Either add `noQuery` or document `/health` as an exception (uptime monitors sometimes add cache-busting parameters).
- **Test:** `contract.e2e.test.js`, "QA-3: /health rejects unknown query parameters" (`it.skip`).

### QA-4: two generic 500 codes (low)
- `errorHandler.js:12` uses `INTERNAL`, which matches the contract.
- `investigationsController.js:63` (`createWithUniqueIncidentId`) throws `HttpError(500, 'INTERNAL_ERROR', …)`.
- A client that matches on `INTERNAL` will miss the second one. Pick one code.
- There is no automatic repro: it needs incident ID collisions on every retry.

### QA-1: §4 error code list is incomplete (low, doc)
- Line 321 lists VALIDATION_ERROR, UNAUTHORIZED, NOT_FOUND, RATE_LIMITED, PAYLOAD_TOO_LARGE, UNSUPPORTED_EMAIL, UNCONFIGURED and INTERNAL.
- The API also returns these codes, all seen in tests or code:
  - `EMAIL_TAKEN` (409 on duplicate register)
  - `INVALID_EMAIL` (400 on binary input)
  - `INVESTIGATION_FAILED`
  - `INTERNAL_ERROR` (QA-4)
  - `RECONNECT_REQUIRED` (409)
  - `FOLDER_NOT_FOUND`
  - `MAILBOX_UNAVAILABLE`
  - `IMAP_LOGIN_FAILED` (400)

### QA-5: §4 and §4.8 are stale (low, doc)
1. **Line 413, POST /mailbox/sync:** the contract says `200 { synced, items }`, but the real response is `{ synced, failed, items }`. This is documented in phase7 interfaces §2c and checked by the mailbox e2e test.
2. **Line 410, the Gmail callback:** the contract says `302 → /mailbox?connected=gmail`. The real redirect is `/mailbox#pending=<id>`, followed by `POST /mailbox/gmail/confirm`.
3. **Missing endpoints:** §4.8 does not list `POST /mailbox/gmail/pending`, `/confirm` or `/discard`.
4. **Line 325:** the "Exception (current code)" note says that routes with no query schema ignore the query string. Since Phase 8 A2 they return 400 (verified for investigations/:id, reports/:id, assistant messages, threat-intel/status, settings/integrations, settings/scoring, auth/me and mailbox/status). Only `/health` (QA-3) and the Gmail callback, which is intentional, still ignore it.

### QA-6: `externalLookupConsent` is optional (info)
- `POST /api/investigations` with only `{ rawEmail }` returns 201 with `externalLookupConsent: false`. §4.2 lists the field as part of the request.
- The safe default is fine. Either confirm this is intended and mark the field optional in §4.2, or require it.
- Pinned by the contract test "QA-6 (info)".

### QA-7: response fields not in the contract (info)
None of these leak anything. They should be added to §4 so the frontend can rely on them:
- `GET /settings/integrations`: top-level `geminiModel` (`settingsController.js:32`).
- Investigation DTO: `parseStatus` and `parseWarnings`.
- IOC items: `createdAt` and `updatedAt`.
- Report body: `reportVersion`, `notice`, `disclaimers`, `investigationCreatedAt` and `investigationStatus`.
- `GET /threat-intel/status`: `providers[].recentRateLimited`. Fade's A5 may move or remove this, so the test does not assert it.

### QA-8: with consent, the link's domain is not looked up on its own (info)
- For phish-credential with consent, TI checks the URL `https://micros0ft-login.top/verify` (VirusTotal and URLhaus) but not the domain `micros0ft-login.top`.
- In `budget.js`, domain-only lookups are only for the sender domain (line 132, then 208–209) and for links on private hosts (lines 194–195).
- This looks deliberate, to save budget, since the URL lookup already covers the host. Please confirm, and document it in §6 if so.

## 3. Contract checks that passed

- **Health, auth and the error envelope:**
  - `health` returns `{status, db, version, time}`.
  - register and login return `{token, user:{id,email,displayName}}`; me returns `user.settings`. No password hash appears anywhere.
  - Wrong password and unknown user get the same 401 message (no account enumeration).
  - No token or a bad token gives 401; an unknown route gives 404 `NOT_FOUND`.
- **Validation:**
  - Empty `rawEmail` → 400. An unknown body key → 400. Binary input → `INVALID_EMAIL`.
  - Over 5 MB → 413 `PAYLOAD_TOO_LARGE`. A `.txt` upload → `UNSUPPORTED_EMAIL`.
  - In lists, `limit=101` or an unknown key → 400. A bad ObjectId → 400.
- **Investigation DTO:**
  - The key set matches the agreed set, and there is no `userId`.
  - `incidentId` matches `PHX-YYYYMMDD-XXXXXX`.
  - With consent false: `aiAnalysis` is `skipped_no_consent`, `threatIntel` is `[]`, and `tiBudget.skipped` is `[{indicator:'*',reason:'no_consent'}]`.
- **IOC exports:**
  - CSV is `text/csv; charset=utf-8`, with the header row, CRLF line endings and the filename `phantomx-iocs-YYYYMMDD.csv`, plus `x-phantomx-export-truncated: false`.
  - It is defanged by default, with no `http(s)://` in the file.
  - JSON export returns `{count, defanged, exportedAt, items, truncated}`. `defanged=false` returns raw values. `format=xml` → 400.
- **Reports:**
  - POST is an upsert, so the same report ID comes back on regenerate.
  - The list rows are `{id, incidentId, investigationId, generatedAt, riskLevel}`.
  - The PDF is `application/pdf`, named `<incidentId>.pdf` and starts with `%PDF-`. The JSON download is an attachment.
- **Assistant:**
  - Without consent, the answer is stored as `unavailable` with the no-consent text.
  - With consent but no key, the text is "Gemini is not configured on the server".
- **Cascades on delete:** IOCs, the report and chat messages are removed, and TI records no longer list the investigation for that user. For mailbox investigations, the triage row is unlinked but kept.
- **Ownership:** another user gets 404 on get, delete, feedback, report create/get/pdf/json and assistant get/post/delete. Their IOC and report lists are empty.
- **Threat intel:** status shows all 3 providers unconfigured. Lookups of a documentation domain or a private IP → 400.
- **Metrics and settings:**
  - The metrics key set matches, and `recentIocs` never carries a raw `value`.
  - Integrations are `[{key, configured, detail}]` with booleans only.
  - Scoring returns `{defaults, overrides, effective}`, and preferences updates work.
- **Mailbox:**
  - **Without keys:** status is 200 and sync is 503 `UNCONFIGURED`.
  - **With fakes:** credentials are never echoed and IMAP opens folders read-only.
  - **Risk order:** phish-credential ranks first, and both legit fixtures are below it and `low`.
  - **IMAP auth results:** IMAP trusts Authentication-Results from `mx1.example.com` for the host `imap.example.com`, so phish-credential shows spf fail, dkim none and dmarc fail.
  - **Disconnect:** only the caller's data is removed. Gmail disconnect revokes the token, and an investigation outlives the connection.
- **Rate limit:** the 11th auth attempt in 15 minutes gets 429 `RATE_LIMITED` with `ratelimit-policy: 10;w=900`.

## 4. Not covered here

- **Fade's lane:** the stale `processing` → failed/timeout sweep (A1) and the per-user TI cap for investigations (A4). Their unit and integration tests are in the full suite run above, but no e2e case drives them.
- **Real providers:** live Gemini, VirusTotal, URLhaus, AbuseIPDB, Google and IMAP servers. There are no keys and no network, by design.
- **Frontend:** the browser UI, the mobile pass (Lane B) and the PDF's visual layout. Only the `%PDF-` header and the headers are checked.

## 5. How to run

```bash
cd backend
npx vitest run tests/e2e          # e2e only (about 25 s)
npx vitest run                    # full suite
```
