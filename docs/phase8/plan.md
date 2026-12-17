# Phase 8: Hardening, QA and security bug bash

Approved by the owner on 2026-12-17. Coordinator: Rex (the only committer). Phase 7 is pushed (`e079b39`).
Baseline: backend 57 files, 1050 passed, 1 skipped; frontend 15 files, 96 passed; `npm run build` OK.

## Rules for everyone
- No commits, pushes or new npm packages without Rex's OK. Never touch `C:\Users\danis\Projects\loghawk`.
- Use synthetic data only (`example.test` addresses, fixtures in `backend/tests/fixtures`). No real inbox and no real event logs.
- No secrets in files, chat, logs or tests. There are no provider keys yet, so live-provider tests are **out of scope** until the owner adds keys through the OpenBot vault.
- Stay inside your lane below. If you need a change in another lane, tell Rex.
- For a local server, run `PORT=<your port> node scripts/devMemory.js` from `backend` (in-memory Mongo). Rex keeps `:5000` and the Vite app on `:5173`. To get a frontend on your own API, run Vite with `--port <n>` and point its proxy at your port, or just use `:5173` → `:5000`.

## Lanes

| Lane | Owner | Edits allowed | Deliverable |
|---|---|---|---|
| A. Backend hardening | **Fade** | `backend/src/**` except `services/mailbox/**`, plus new or updated backend tests | Fixes A1 to A5, with tests |
| B. Mobile and responsive pass | **Gemini** | `frontend/src/**` (incl. `Layout.jsx` and `components/ui.jsx` for this phase), `frontend/tests/**` | All 11 pages usable at 360 px and 768 px, with tests where it makes sense |
| C. End-to-end QA | **Mark** | New files only, under `backend/tests/e2e/**` and `docs/phase8/qa-report.md` | Scripted end-to-end runs over all fixtures, plus a bug list |
| D. Security bug bash | **Alan** | `docs/phase8/security-findings.md` only (findings, no code edits) | Findings with severity, file:line, fix and a test idea |
| E. Review of A + B | **Ghost** | none (read-only) | Review once A and B report done |

### A. Backend hardening (Fade)
- **A1 Stuck `processing` investigations** (HANDOFF §11 #2):
  - Investigations whose `status: 'processing'` is older than `PROCESSING_STALE_MINUTES` (default 5) must be shown and treated as `failed` with `failureReason: 'timeout'`.
  - Implement it as a lazy sweep: an atomic `updateMany` on list, get and metrics for that user, plus a guard so the sweep runs at most once a minute per instance. There is no cron on Vercel Hobby.
  - Update the DTO enum or docs if a new reason is added. Tests: stale → failed, fresh untouched, other users untouched.
- **A2 Strict empty query schemas** (§11 #5):
  - Every route that takes no query string gets a strict empty query schema, so `?anything=1` → `400 VALIDATION_ERROR`.
  - Keep `GET /mailbox/gmail/callback` non-strict (Google adds params).
  - Add one test per router.
- **A3 TI budget env vars** (§11 #4): move the parsing in `dailyQuota.js` into `config/env.js` (Zod, same defaults), and update `.env.example` comments.
- **A4 Per-user TI cap for investigations** (§11 #3): pass `userId` into `runInvestigation` so investigation lookups count against the same per-user daily cap as manual lookups. Over the cap, TI is skipped as `quota_exceeded` and the investigation still completes, scored as partial. Add tests.
- **A5 `recentRateLimited`** (§11 #9): move it from instance memory to the Mongo store used by `dailyQuota`, or remove the field and document that. Pick the simpler option and say which one you chose.

### B. Mobile and responsive pass (Gemini)
- Targets: 360×740 (phone) and 768×1024 (tablet), and keep desktop unchanged.
- Sidebar:
  - It collapses to a menu button with an accessible drawer: focus trap, Esc to close, `aria-expanded`.
  - The nav closes after navigation.
- Content:
  - Tables either scroll horizontally inside their card or switch to stacked rows.
  - No page-level horizontal scroll on any of the 11 pages.
  - Charts resize. Forms and buttons have touch targets of at least 40 px.
  - The email preview iframe and the report preview fit the width.
- Keep every security property: sandbox, no hrefs from email data, defanging, and the password field rules.
- Tests: drawer open/close, `aria-expanded`, Esc, and closing on navigation. Use a jsdom matchMedia mock if needed.
- Rex will check real layouts in the browser afterwards.

### C. End-to-end QA (Mark)
- Use supertest + mongodb-memory-server against the real app (no network). For every fixture in `backend/tests/fixtures`, run the paths that apply:
  - register → preview → investigate (consent false) → get → feedback → IOC list/export → report JSON/PDF → assistant (unavailable without a key) → delete. Check the cascades.
- Also cover mailbox with the existing fakes (`tests/helpers/mailboxFakes.js`): IMAP connect → sync → list → Deep Investigate → delete investigation (unlinks) → disconnect.
- Assert the response shapes against `docs/phase1/architecture-and-contracts.md` §4. List every contract mismatch you find.
- Write `docs/phase8/qa-report.md`: what was run, pass/fail, and bugs with repro steps and severity. Don't fix product code; report it.

### D. Security bug bash (Alan)
Treat the whole app (backend + frontend) as an attacker would, on a local dev server with fake users only. Check at least:
- auth and JWT handling
- IDOR on every `:id` route
- NoSQL and operator injection
- mass assignment
- stored and reflected XSS through every user- or email-controlled field (subject, sender, filenames, IOC values, AI text, report fields, notes)
- CSV and PDF injection
- CSP and helmet headers on API and SPA
- rate limits, including bypass via header spoofing and `trust proxy`
- upload limits and malformed MIME
- error leakage
- `npm audit` for both packages, with a triage of each advisory
- the Vercel config (`vercel.json`, `api/index.js`)

Write `docs/phase8/security-findings.md`. Don't fix code; Rex will route the fixes.

## Done means
- Each lane reports changed files, test totals and anything not done.
- Rex runs the full suites, a live mobile and desktop smoke test, and a clean-checkout test, routes fixes, updates README/HANDOFF, commits, pushes, and asks the owner about Phase 9 (Vercel deploy).
