# PHANTOMX — PROJECT HANDOFF DOCUMENT

**Snapshot date:** 2026-12-16 (IST) · **Prepared by:** Rex (OpenBot coordinator agent)
**Repo:** `C:\Users\danis\OpenBot\Shared\PhantomX` (local) → GitHub `DanishNawazAhmed/phantomx` (public)
**Purpose:** let any AI coding assistant continue PhantomX with no lost context. Everything below was checked against the code on the snapshot date. Where something is not built, it says **NOT IMPLEMENTED**.

> No secrets are in this document. No API keys, passwords, OAuth secrets or tokens exist in the repo; `.env` is git-ignored. Real keys will be provided by the owner through the OpenBot vault and Vercel environment variables, never in chat or files.

---

## 0. TL;DR — where things stand

| Phase | Scope | Status |
|---|---|---|
| 1 | Architecture, schemas, API contracts, scoring model, threat model | ✅ Done, approved (`docs/phase1/*`) |
| 2 | Scaffolding, env validation, DB, `/api/health`, auth (register/login/me), Vercel skeleton | ✅ Done, pushed (commit `434622c`) |
| 3 | Forensics core: parsing + safe preview, SPF/DKIM/DMARC forensics, 25 rules, IOC extraction | ✅ Done, security-reviewed, pushed (`e53cbcc`, `e6b5ddb`) |
| 4 | Threat intel (VT/URLhaus/AbuseIPDB), Gemini analysis, MITRE mapping, scoring, investigation persistence + CRUD | ✅ Done, security-reviewed by Alan, fixes applied, **pushed** (`c8dda82`, `b45030d`) |
| 5 | AI SOC Assistant, incident reports (JSON/PDF), feedback, IOC list/export, metrics, settings endpoints | ✅ Done, security-reviewed, pushed (`5a7ef64`) |
| 6 | Frontend pages 1–10 | ✅ **Done and pushed** (passed Alan's Phase 6 security review, P6-0..P6-4 fixed) |
| 7 | Gmail OAuth + IMAP mailbox integration, two-stage triage, Mailbox Scanner page | ✅ **Done and pushed** (contract `docs/phase7/interfaces.md`). Backend by Alan, page by Gemini. Security reviews: page by Alan (PASS, L1–L3 fixed), backend by Ghost (H1 reverse Gmail linking, M1, M2, L1–L5, then N1, N2, I1, I2 — all fixed and re-verified). Live Gmail test not done yet (needs owner's OAuth client) |
| 8 | Hardening, mobile layout, e2e QA, security bug bash | ✅ **Done and pushed** (plan `docs/phase8/plan.md`, findings `docs/phase8/security-findings.md`, QA `docs/phase8/qa-report.md`). Backend hardening by Fade, mobile layout by Gemini, e2e by Mark, bug bash by Alan, review by Ghost (F1–F7 fixed), docs by Carl. Live provider/Gmail tests still need the owner's keys |
| 9 | Deploy to Vercel + Atlas, final README | ✅ **Live at https://phantomx-neon.vercel.app** (Vercel Hobby project `phantomx`, auto-deploys from `main`; MongoDB Atlas FREE cluster via the Vercel integration, region iad1). Live smoke test passed. AI/TI/Gmail keys not set yet, so those features show "not configured" |

**Git state at snapshot:**
```
(Phase 9 commit)                                                                    ← origin/main
47cabd0 Phase 8: hardening, mobile layout, e2e QA, security bug bash
(Phase 7 commit) Phase 7: Gmail OAuth + IMAP mailbox, triage, Mailbox Scanner
fbf9a20 Phase 6: frontend pages 1-10 + security review fixes
5a7ef64 Phase 5: assistant, reports, feedback, IOC export, metrics, settings
b45030d Phase 4: security review fixes (Alan)
c8dda82 Phase 4: investigations pipeline, threat intel, Gemini AI, MITRE, scoring
e6b5ddb Phase 3: security review fixes (Alan) + owner fixes
e53cbcc Phase 3: forensics core (ingestion, auth forensics, rules, IOCs)
434622c Phase 1 design docs + Phase 2 scaffolding: env, db, health, auth
Uncommitted: nothing (Phase 9 pushed).
Only this file (docs/HANDOFF.md) is the handoff of record; other agents' copies outside the repo are superseded.
```

---

## 1. Project overview

PhantomX is an **AI-assisted phishing detection, email forensics and threat-intelligence platform** for Tier 1/Tier 2 SOC analysts. It's a portfolio project for a SOC Analyst L1 candidate. All data in tests and demos is **synthetic**.

Core principle (from `docs/SPEC.md`): **deterministic forensics + real threat intel decide the risk score; Gemini only explains and correlates**. Gemini can move the score by at most ±10 points, can never invent IOCs, and is optional: the app works fully without it.

Inputs: `.eml` upload or pasted raw email (built). Gmail (read-only OAuth) and IMAP mailbox sync with local-only triage (Phase 7).
Outputs: a saved Investigation with parsed email, auth results, rule detections, IOCs, TI results, MITRE mappings, a 0–100 risk score with breakdown, and optional AI analysis. Reports, assistant chat, metrics and the UI come in Phases 5–6.

The master specification is `docs/SPEC.md` (196 lines; strict phase gates: **the owner must approve each phase before the next starts**). Approved design decisions are in `docs/phase1/architecture-and-contracts.md` §0.

---

## 2. Architecture

```mermaid
flowchart LR
  subgraph Browser
    UI[React 18 + Vite SPA<br/>Tailwind v4 · Recharts · DOMPurify]
  end
  subgraph Vercel["Vercel (one project, planned)"]
    STATIC[Static frontend /]
    FN[api/index.js → Express app<br/>helmet · rate-limit · zod · JWT]
  end
  subgraph Backend services
    EMAIL[email: multer memory + mailparser]
    AUTHF[auth/header forensics]
    DET[detection rules]
    IOC[IOC extractor]
    TI[threat-intelligence<br/>VT · URLhaus · AbuseIPDB]
    MITRE[MITRE mapper]
    SCORE[scoring engine]
    AI[ai: @google/genai]
    REP[reports: pdfkit · Phase 5]
    MBX[mailbox: googleapis · imapflow · Phase 7]
  end
  DB[(MongoDB Atlas)]
  UI -->|HTTPS, Bearer JWT, same origin| FN
  UI --> STATIC
  FN --> EMAIL --> AUTHF --> DET --> IOC --> TI --> MITRE --> SCORE --> AI
  FN --> REP
  FN --> MBX
  FN <--> DB
  TI -->|consent only, sanitised URLs| EXT[VirusTotal v3 / URLhaus v1 / AbuseIPDB v2]
  AI -->|consent only, delimited + redacted| GEM[Gemini API]
  MBX -->|gmail.readonly / IMAP TLS| MAIL[Gmail API / IMAP]
```

**Deployment design (approved, not yet deployed):** a single Vercel project. Vite builds the static frontend (`frontend/dist`). The same Express app (`backend/src/app.js`) runs as **one Vercel serverless function** (`api/index.js`) serving `/api/*`, so frontend and API share one origin (no CORS in production). MongoDB Atlas M0 (free) is the database. Locally, `backend/src/server.js` calls `app.listen(PORT)`. The app is portable to Render unchanged.

```js
// api/index.js (actual)
let app;
export default async function handler(req, res) {
  const env = getEnv();
  app ??= createApp();
  try { await connectDb(env.MONGODB_URI); }
  catch (err) { logger.error('MongoDB connection failed', { message: err?.message }); } // /api/health still answers db:"down"
  return app(req, res);
}
```

`vercel.json`: install backend + frontend, build frontend, `functions["api/index.js"] = { maxDuration: 60, includeFiles: "backend/**" }`, rewrites `/api/(.*) → /api/index.js` and SPA fallback, plus strict security headers (CSP `default-src 'self'`, `frame-ancestors 'none'`, HSTS, nosniff, no-referrer). Helmet covers API responses; the static SPA gets its CSP from `vercel.json`.

---

## 3. Technology stack (exact, from package.json)

**Runtime:** Node.js **>= 22** (required by `@google/genai` 3.x; engines set in root, backend, frontend). ES Modules everywhere (`"type": "module"`); never `require()`.

**Backend (`backend/package.json`)**
| Package | Version | Use |
|---|---|---|
| express | ^4.22.3 | HTTP (Express 4: async errors need `asyncHandler`) |
| zod | ^4.6.7 | env + request validation (strict) |
| mongoose | ^9.13.5 | MongoDB ODM, `sanitizeFilter: true` globally |
| multer | ^2.5.0 | `.eml` upload, **memory storage only** |
| mailparser | ^3.15.5 | `simpleParser` |
| @google/genai | ^3.9.0 | Gemini (official SDK only) |
| helmet ^9.0.0, cors ^2.8.6, express-rate-limit ^8.7.6 | | security middleware |
| bcryptjs ^3.0.3, jsonwebtoken ^9.0.3 | | auth (HS256 JWT) |
| pdfkit | ^0.21.0 | installed, **used in Phase 5** |
| googleapis ^191.0.0, imapflow ^2.15.0 | | installed, **used in Phase 7** |
| dev: vitest ^5.1.2, supertest ^7.3.2, mongodb-memory-server ^12.0.0 | | tests |

**Frontend (`frontend/package.json`)**: react/react-dom ^18.3.1, react-router-dom ^6.30.6 (spec pins v6), recharts ^3.11.3, lucide-react ^1.92.0, dompurify ^3.5.1; dev: vite ^8.4.4, @vitejs/plugin-react ^6.3.1, tailwindcss + @tailwindcss/vite ^4.3.5 (v4, no tailwind.config.js), vitest ^5.1.2, @testing-library/react ^16.3.3, jest-dom, user-event, jsdom.

**Not used, on purpose:** `@google/generative-ai` (legacy), `express-mongo-sanitize` (deprecated; `sanitizeFilter` instead), `node-imap` (legacy).

---

## 4. Folder and file structure (tracked files, annotated)

```
PhantomX/
├─ package.json                 # root scripts: test (both), build (frontend); engines node>=22
├─ vercel.json                  # build/rewrites/maxDuration 60/security headers
├─ api/index.js                 # Vercel serverless entry → Express app
├─ README.md                    # status + full API table (updated in Phase 5); final version in Phase 9
├─ .gitignore                   # node_modules, dist, coverage, .env, .env.*, !.env.example, .vercel, *.log
├─ docs/
│  ├─ SPEC.md                   # master spec (the owner's prompt)
│  ├─ HANDOFF.md                # this file
│  ├─ phase1/architecture-and-contracts.md  # decisions D1–D11, schemas §3, API contracts §4, env §5, team plan §7
│  ├─ phase1/scoring-and-rules.md           # score model, caps, auth/TI points, 25-rule catalogue, worked examples
│  ├─ phase1/threat-model.md                # STRIDE, Vercel risks, residual risks R1–R11
│  ├─ phase3/interfaces.md                  # ParsedEmail / analyzeAuth / runRules / extractIocs shapes
│  ├─ phase4/interfaces.md                  # TI / MITRE / AI / scoring / pipeline shapes
│  ├─ phase4/provider-api-notes.md          # official-docs fact check of VT, URLhaus, AbuseIPDB, @google/genai
│  ├─ phase5/interfaces.md                  # Phase 5 split + contracts (assistant, reports, metrics, settings, feedback, IOCs)
│  └─ setup/api-keys.md                     # plain-language guide to get every key (Atlas, Gemini, VT, URLhaus, AbuseIPDB, secrets)
├─ backend/
│  ├─ package.json · package-lock.json · vitest.config.js · .env.example
│  ├─ scripts/devMemory.js      # local: in-memory MongoDB + random JWT secret, then starts server.js
│  ├─ src/
│  │  ├─ app.js                 # createApp(): helmet, cors, 100kb JSON (except large-JSON routes), /api router, errors
│  │  ├─ server.js              # local listen
│  │  ├─ config/ env.js (zod env + feature flags) · db.js (cached connection, sanitizeFilter) ·
│  │  │          scoringDefaults.js (RULE_WEIGHTS, CATEGORY_CAPS, AI_MODIFIER_MAX, BANDS) ·
│  │  │          brands.js (protected brands, TLDs, shorteners) · mitre.js (8-technique allowlist)
│  │  ├─ controllers/ authController · healthController · investigationsController · threatIntelController
│  │  ├─ routes/ index.js (mounts) · auth.js · investigations.js · threatIntel.js
│  │  ├─ middleware/ requireAuth · validate (zod → req.valid) · rateLimiters (Mongo store in prod) ·
│  │  │              upload (multer memory, .eml checks) · errorHandler (+notFound)
│  │  ├─ models/ User · Investigation · Ioc · ThreatIntelCache · RateLimitHit · plugins.js (toJSON id mapping)
│  │  ├─ services/
│  │  │  ├─ email/ parseEmail · extractUrls · safePreview · authForensics · receivedHops
│  │  │  ├─ detection/ runRules · levenshtein · domains · rules/{impersonation,headers,urls,attachments,socialEngineering}
│  │  │  ├─ ioc/ extractIocs · defang · ipFilters (isPublicUrlHost, classifyUrlHost) · exportCsv
│  │  │  ├─ threat-intelligence/ index (runThreatIntel, lookupIndicator, getProviderStatus) · virusTotal ·
│  │  │  │                       urlhaus · abuseIpdb · cache · budget · sanitizeUrl · providerHttp
│  │  │  ├─ ai/ geminiClient · analysisSchema · prompts · analyzeEmail · verifyIocs
│  │  │  ├─ mitre/ mapMitre
│  │  │  ├─ scoring/ scoreInvestigation · bands
│  │  │  ├─ pipeline/ runInvestigation   (orchestrator, no DB writes)
│  │  │  ├─ reports/   buildReport.js, renderPdf.js (Phase 5)
│  │  │  └─ mailbox/   crypto, gmailConnector, imapConnector, hostGuard, triage, byteBudget (Phase 7)
│  │  ├─ utils/ asyncHandler · httpError · logger (secret redaction) · incidentId
│  │  └─ validators/ auth · investigations · threatIntel
│  └─ tests/
│     ├─ fixtures/*.eml (8 synthetic: phish-credential, phish-attachment, bec-wire, html-only, injection,
│     │                  legit-bank-alert, legit-newsletter, malformed) + README.md (expected results)
│     ├─ helpers/db.js (mongodb-memory-server)
│     ├─ unit/ ai/ · detection/ · email/ · ioc/ · mitre/ · pipeline/ · scoring/ · ti/ · env · logger · asyncHandler
│     ├─ integration/ auth · investigations (preview) · investigationsCrud · threatIntel · rateLimitStore
│     └─ security/ phase3/phase4/phase5.security.test.js
└─ frontend/
   ├─ package.json · vite.config.js (react, tailwind, /api proxy → :5000, vitest jsdom) · index.html · .env.example
   ├─ public/favicon.svg
   ├─ src/ main.jsx (BrowserRouter w/ v7 future flags) · App.jsx (one route) · index.css (@import "tailwindcss")
   │       pages/SystemStatus.jsx (calls /api/health) · components/StatusBadge.jsx · services/api.js (fetch wrapper)
   └─ tests/ setup.js · SystemStatus.test.jsx · api.test.js
```

---

## 5. Features — status

### 5.1 Implemented and tested (backend)
| Feature | Where | Notes |
|---|---|---|
| Env validation, fail fast | `config/env.js` | `MONGODB_URI`, `JWT_SECRET` (≥32) required; optional keys → `features.{gemini,virustotal,urlhaus,abuseipdb,mailboxEncryption,gmailOAuth}` |
| Health | `GET /api/health` | `{ status, db: up/down, version, time }` |
| Auth | `POST /auth/register`, `POST /auth/login`, `GET /auth/me` | bcrypt, HS256 JWT `{sub}`, 2 h; password 10–128 with letter+number; generic login error |
| Rate limiting | `middleware/rateLimiters.js` | per user (or IP) / 15 min: auth 10, preview 30, investigate 20, tiLookup 20, assistant 30, mailboxSync 10, general 300. **Mongo-backed store in production** (`MongoRateLimitStore`, `RateLimitHit`), memory locally |
| Email ingestion + safe preview (Module A) | `POST /api/investigations/preview`, `services/email/*`, `middleware/upload.js` | `.eml` multipart or JSON `{rawEmail}`; memory only; size cap `MAX_EML_BYTES`; binary/empty rejected; malformed MIME → `parseStatus: 'partial'` + `parseWarnings`; bidi/control chars stripped from preview; nothing saved |
| Auth & header forensics (Module C) | `services/email/authForensics.js`, `receivedHops.js` | SPF/DKIM/DMARC classified `pass|fail|softfail|neutral|none|unknown`, alignment (dkimAligned only from passing signatures, else null), Received hop chain, "Header-Observed (Unverified Independently)" disclaimer; no Received-SPF fallback in trusted mode |
| Rule engine (Module B) | `services/detection/**` | 28 rules (R-IMP-001..005, R-HDR-001..002, R-URL-001..008, R-ATT-001..007, R-SE-001..006; R-ATT-007 bidi-disguised filename and R-SE-006 bidi in subject added in Phase 8; R-URL-008 look-alike link host added after Phase 9); ReDoS-safe regexes; Unicode homograph handling |
| IOC extraction (Module G service) | `services/ioc/*` | url/domain/ipv4/email/filename/sha256, dedupe, defang, private/reserved IP exclusion, CSV formula-injection neutralisation (`exportCsv.js`). HTTP routes: see §5.2 |
| Threat intel (Module E) | `services/threat-intelligence/**` | see §7 |
| Gemini analysis (Module D) | `services/ai/**` | see §9 |
| MITRE mapping (Module H) | `services/mitre/mapMitre.js`, `config/mitre.js` | deterministic, 8-technique allowlist, evidence required; T1566.003 never mapped deterministically |
| Risk scoring (Module F engine) | `services/scoring/*` | see §9.4; per-user overrides read from `user.settings.scoring` (settings API: `/api/settings/scoring`, Phase 5) |
| Pipeline orchestrator | `services/pipeline/runInvestigation.js` | see §9.1 |
| Investigations CRUD | `POST/GET /api/investigations`, `GET/DELETE /api/investigations/:id` | owner-scoped, see §6 and §8 |
| Threat-intel endpoints | `GET /api/threat-intel`, `POST /api/threat-intel/lookup`, `GET /api/threat-intel/status` | owner-scoped list; on-demand lookup (limiter tiLookup) |

### 5.2 Phase 5 — built, tested, security-reviewed and pushed
Contract: `docs/phase5/interfaces.md`. All routers are mounted in `routes/index.js`.
| Item | Owner | State |
|---|---|---|
| Module I: AI SOC Assistant, `GET/POST/DELETE /api/assistant/:investigationId/messages` (`AssistantMessage`, `services/ai/assistant.js`). Body field is `message`. Gemini only when the investigation has consent; otherwise a stored `unavailable` turn (reason `no_consent` / `missing_api_key` / …), still 201 | Mark | ✅ built + tested |
| Module J: incident reports, `POST/GET /api/reports`, `GET /api/reports/:id`, `/:id/pdf`, `/:id/json` (`IncidentReport` unique per user+investigation, `buildReport` defangs all IOCs/URLs/emails/IPs, `renderPdf` with pdfkit) | Mark | ✅ built + tested |
| Module K: `GET /api/metrics/dashboard?days=` (`services/metrics/computeMetrics.js`) | Fade | ✅ built + tested |
| Settings: `GET /api/settings/integrations` (booleans + model name only), `GET/PUT /api/settings/scoring` (`settingsBounds.js`), `PUT /api/settings/preferences` | Fade | ✅ built + tested |
| Feedback: **`PUT`** (not PATCH) `/api/investigations/:id/feedback` `{label, notes≤4000}` → `{feedback:{label,notes,labeledAt}}` | Rex | ✅ built + tested |
| `GET /api/iocs`, `GET /api/iocs/export?format=csv\|json&defanged=` (≤5000 rows, 30/15 min limiter; defanged export also defangs the evidence text) | Rex | ✅ built + tested |
| DELETE cascade to IOCs + reports + assistant messages; persist failure marks record `failed` (`persist_error`) and logs name/code only | Rex | ✅ built + tested |
| Alan Phase 4 findings 5/6: `cached` removed from TI lookup/list, investigation DTO and reports; global daily provider budget + per-user daily manual-lookup cap (`threat-intelligence/dailyQuota.js`, env `TI_DAILY_BUDGET_*`, `TI_USER_DAILY_PROVIDER_CALLS`) | Timmy, Rex | ✅ built + tested |
| Phase 5 security review | Alan | done (P5-1..P5-5 fixed, tests/security/phase5.security.test.js) |
| SPEC / architecture docs aligned to code (gemini-3.8-flash, Node 22, PUT feedback, no `cached`) | Carl | edits committed with Phase 5 |

### 5.2b Phase 6 — frontend built, tested, security-reviewed and pushed
Contract: `docs/phase6/interfaces.md`. React 18 + React Router 6 + Tailwind v4 + Recharts; pages are lazy-loaded (`App.jsx`).
| Item | Owner | State |
|---|---|---|
| Foundation: `services/api.js` (fetch wrapper, 401 handler, safe downloads), `auth/AuthContext.jsx` (token in memory + sessionStorage `phx_token`, never localStorage), `components/ui.jsx`, `Layout.jsx` (sidebar + mobile drawer), `RequireAuth.jsx`, `lib/format.js` (labels, tones, display-only `defangText`) | Rex | ✅ built + tested |
| Pages 1–4 + 7: Login/Register, Dashboard (KPIs, Recharts), Email Analysis (upload/paste, safe preview, consent toggle with Gemini free-tier wording), Investigation Results (gauge, score breakdown, 8 tabs, analyst feedback), History (filters in the URL, delete) | Rex | ✅ built + tested |
| Safe HTML preview: `lib/sanitizeEmailHtml.js` (DOMPurify, all hrefs removed, remote images blocked, CSS url()/escapes stripped) inside `<iframe sandbox="">` with a meta CSP; plain text by default | Rex | ✅ built + tested |
| Pages 5, 6, 8, 9, 10: Threat Intelligence, IOC Explorer (defang on by default, CSV/JSON export), AI SOC Assistant (plain-text answers), Incident Reports (preview, PDF/JSON), Settings & System Health (read-only integrations, consent default, scoring overrides) | Gemini agent | ✅ built + tested |
| Assistant evidence JSON per-value neutralisation (P6-0, Ghost's finding: full-width quotes could forge evidence fields) | Rex | ✅ fixed + tests |
| TI cache timing privacy (P6-1): cache hits store this run's answer time; legacy cached rows show the investigation time in DTO, TI list and reports | Alan | ✅ fixed + tests |
| Phase 6 security review | Alan | done (P6-0..P6-4, tests/security/phase6.security.test.js, frontend tests/lib/phase6.security.test.jsx) |
| Contract docs aligned to code (metrics definitions, IOC export envelope, report DTO, ignored query strings) | Carl | committed with Phase 6 |

### 5.2c Phase 7 — done

| Item | Owner | Status |
|---|---|---|
| Mailbox backend: AES-256-GCM crypto, MailboxConnection / TriagedMessage / OAuthState / PendingGmailGrant models, Gmail OAuth (read-only, PKCE, confirm step), IMAP connector + SSRF host guard, Stage-1 local triage sync, Stage-2 Deep Investigate, disconnect, DELETE cascade | Alan | built + mocked tests |
| Mailbox Scanner page (page 11) incl. Gmail confirm card, deferred rows, failed-fetch warning | Gemini | built + tests |
| Route `/mailbox`, nav entry, `api.*` mailbox methods, contract `docs/phase7/interfaces.md` | Rex | done |
| Security review: Gemini page (Alan) | Alan | PASS, L1–L3 + I1 fixed |
| Security review: backend (Ghost) | Ghost | H1, M1, M2, L1–L5 fixed and re-verified CLOSED; follow-ups N1 (no revoke of a live connection's grant on cancel/expiry/mismatch), N2 (revoke on failed confirm → 502), I1, I2 fixed by Alan |
| Live Gmail test | Owner + Rex | not done (needs the owner's Google OAuth client in the vault) |

### 5.2d Phase 8 — done

| Item | Owner | Status |
|---|---|---|
| Stale `processing` sweep (failed/`timeout`, `PROCESSING_STALE_MINUTES` 2–1440, default 5); strict empty query schemas on every route incl. `/health`; TI budget env in `config/env.js`; per-user TI cap now covers investigations; shared TI rate-limit state in Mongo | Fade | built + tests |
| Security: weak/placeholder `JWT_SECRET` rejected (stricter on Vercel/production); stack traces only with `DEBUG_ERRORS` locally; Mongo limiter store forced in production; login throttle (account+IP 10/15 min, account ceiling 50/15 min, HMAC keys); `TRUST_PROXY`; 72-byte password limit at register; bidi stripping in stored fields + rules R-ATT-007/R-SE-006; mailparser auto-linking off; `Cache-Control: no-store` + API CSP; `/health` → `{status, db, time}`; CSV guard (NFKC, leading whitespace/format chars); error code `INTERNAL` only | Fade | built + tests; Ghost review F1–F7 fixed |
| Mobile/tablet layout: drawer nav below `lg` (focus trap, Esc, inert), no horizontal scroll at 360/768 px on all pages, 40 px touch targets, `<Iso>`/`stripBidi` on all email-derived text, version removed from System Status, register 72-byte check | Gemini | built + tests; Ghost review: no High/Medium, Infos fixed |
| e2e contract + mailbox tests (`backend/tests/e2e/`) and QA report | Mark | done |
| Security bug bash (16 findings; D-06, D-08, D-09, D-12, D-16 accepted/deferred) | Alan | done |
| Contract, scoring, threat-model and setup docs aligned | Carl | done |
| Live check at 360 and 768 px in a browser (all 10 pages, drawer, RLO subject) | Rex | done |

### 5.3 Not yet implemented
- `SystemStatus.jsx` (Phase 2) is kept but no longer routed.
- **Optional keys on the live site:** `GEMINI_API_KEY`, `VT_API_KEY`, `URLHAUS_API_KEY`, `ABUSEIPDB_API_KEY`, `GOOGLE_CLIENT_ID/SECRET/REDIRECT_URI` are not set on Vercel yet (owner's free accounts needed). Production Gmail redirect URI will be `https://phantomx-neon.vercel.app/api/mailbox/gmail/callback`.

### 5.4 Phase 9 — deployment (done)

| Item | Status |
|---|---|
| Vercel project `phantomx` (Hobby, scope danishnawazahmeds-projects), Git-connected to `DanishNawazAhmed/phantomx` `main` (pushes auto-deploy), Node 26.x (engines `>=22`), region iad1 | done |
| MongoDB Atlas FREE cluster `phantomx-db` via the Vercel MongoDB Atlas integration (owner accepted the terms); `MONGODB_URI` injected for Production + Preview | done |
| Vercel env (Production): `MONGODB_URI`, `JWT_SECRET` + `MAILBOX_ENCRYPTION_KEY` (generated locally, piped to `vercel env add --sensitive`, never displayed), `MAX_EML_BYTES=4194304`, `CORS_ORIGIN` = `FRONTEND_URL` = live URL. `NODE_ENV` left unset (Vercel sets production at runtime; setting it would skip devDependencies at build) | done |
| Final README | Carl |
- **JWT revocation** (`tokenVersion`): mentioned in threat model R3, not built; there's no password-change endpoint either.
- **Live tests against real providers:** never run (no keys yet). All TI/Gemini behaviour is verified with mocks only.

---

## 6. Database schema and relationships

All schemas: `timestamps: true`, camelCase, `toJSON` maps `_id → id` and removes `__v` (`models/plugins.js`), `mongoose.set('sanitizeFilter', true)` and `strictQuery` in `config/db.js`. Every user-owned document has `userId`; **every query filters by `userId: req.user.id`; cross-user access returns 404.**

```mermaid
erDiagram
  User ||--o{ Investigation : owns
  User ||--o{ Ioc : owns
  Investigation ||--o{ Ioc : has
  Investigation ||--o{ AssistantMessage : "has (Phase 5)"
  Investigation ||--o| IncidentReport : "has (Phase 5)"
  User ||--o| MailboxConnection : "has (Phase 7)"
  MailboxConnection ||--o{ TriagedMessage : "has (Phase 7)"
  TriagedMessage }o--o| Investigation : "linkedInvestigationId (Phase 7)"
  ThreatIntelCache }o..o{ Investigation : "global cache, matched by indicator"
```

**Built:**
- **User** (`models/User.js`): `email` (unique, lowercase, ≤254), `passwordHash` (`select:false`, bcrypt), `displayName` (≤80), `settings.externalLookupDefault` (bool, default false), `settings.scoring { categoryCaps: Map<Number>, ruleWeights: Map<Number>, bands {low 19, moderate 39, high 69}, aiModifierEnabled (true) }`. toJSON deletes `passwordHash`.
- **Investigation** (`models/Investigation.js`): `userId` (index), `incidentId` (unique, `PHX-YYYYMMDD-XXXXXX`), `source` upload|paste|mailbox, `status` processing|completed|partial|failed, `failureReason`, `externalLookupConsent`, `parseStatus` complete|partial, `parseWarnings[]`, `email {subject, messageId, date, from{name,address,domain}, to[], replyTo, returnPath, textBody ≤200k, htmlBody ≤500k (raw; render only via DOMPurify in sandboxed iframe), urls[{href, displayText, domain, mismatch}], attachments[{filename, contentType, size, sha256}], sizeBytes}`, `headers {raw[{key,value}] (≤300 entries, ≤4 KB each), receivedHops[]}`, `authResults {spf, dkim[], dmarc, alignment, disclaimer}`, `detections[]`, `threatIntel[]` (TiRecord), `tiBudget`, `mitreMappings[]`, `riskScore` (0–100, default 0), `riskLevel` low|moderate|high|critical (default low), `scoreBreakdown[]`, `aiAnalysis {status, reason, model, result{…}, unverifiedIocsDropped[], confidenceModifier −10..10}`, `feedback {label, notes ≤4000, labeledAt}`. Indexes `{userId, createdAt:-1}`, `{userId, riskLevel}`, `{userId, 'feedback.label'}`. Exports `RISK_LEVELS`, `FEEDBACK_LABELS`, `INVESTIGATION_STATUSES`.
- **Ioc** (`models/Ioc.js`): `userId`, `investigationId`, `value` (≤4096), `defangedValue` (≤8192), `type` url|domain|ipv4|email|filename|sha256, `sourceLocation`, `reputationStatus` malicious|suspicious|clean|unknown|not_checked, `confidence` low|medium|high, `evidence` (≤2000). Unique `{investigationId, type, value}`; index `{userId, type, value}`.
- **ThreatIntelCache** (`models/ThreatIntelCache.js`): **global** (public reputation data), `provider`, `indicatorType`, `indicator`, `status`, `verdict`, `stats`, `checkedAt` with **TTL 21600 s (6 h)**; unique `{provider, indicatorType, indicator}`. Only `ok`/`not_found` cached. Users only see TI rows for indicators in their own investigations.
- **RateLimitHit**: `_id` = `rl:<limiter>:<key>`, `hits`, `resetAt` (production rate-limit store).

**Phase 5 (built):** IncidentReport (unique `{userId, investigationId}`, `report` Mixed), AssistantMessage (`role user|assistant`, `content ≤8000`, `status ok|unavailable`, `reason`); both deleted with their investigation. **Planned:** MailboxConnection (one per user, `encryptedCredentials {iv, authTag, ciphertext}` `select:false`), TriagedMessage (unique `{userId, folder, externalMessageId}`, raw message not stored), OAuthState (`stateHash`, TTL 10 min) (Phase 7).

---

## 7. API integrations and configuration

All keys come only from `getEnv()`; missing keys turn the feature off (`unconfigured`) instead of crashing. **Outbound calls happen only when the user ticks `externalLookupConsent`** (gates both TI and Gemini). Tests never hit the network (`fetch` stubbed, Gemini client mocked).

### 7.1 VirusTotal v3 (`virusTotal.js`)
- Header `x-apikey: VT_API_KEY`. `GET /api/v3/urls/{base64url(url) without =}`, `/domains/{domain}`, `/files/{sha256}`. **No IPv4 lookups on VT** (spec lists url/domain/file).
- Budget **4 per investigation**, priority sha256 → rule-flagged URLs → sender domain. Requests **sequential**; after the first HTTP 429 (either `QuotaExceededError` or `TooManyRequestsError`), no more VT calls in that run: remaining candidates get `rate_limited` with `stats.reason: 'skipped_after_429'`. No retries.
- Verdict: ≥2 malicious engines → malicious; 1 malicious or any suspicious → suspicious; only harmless/undetected → clean. 404 → `not_found`. Errors/timeouts → verdict `unknown` (**never clean**).
- Free tier: 4 req/min, 500/day, non-commercial only → quick repeated tests will show `partial`.

### 7.2 URLhaus v1 (`urlhaus.js`)
- `POST https://urlhaus-api.abuse.ch/v1/url/`, `Auth-Key: URLHAUS_API_KEY` (mandatory since 2025-06-30; no key → `unconfigured`, no request), body `application/x-www-form-urlencoded` `url=…`.
- Budget 5 unique URLs. Only HTTP 200 + `query_status: no_results` = `not_found`; `ok` = listed; any other query_status or HTTP 404 → `error`/`unknown`. Missing tags → `[]`.

### 7.3 AbuseIPDB v2 (`abuseIpdb.js`)
- `GET https://api.abuseipdb.com/api/v2/check?ipAddress=…&maxAgeInDays=90`, headers `Key`, `Accept: application/json`.
- Budget 3 unique **public** IPv4. Verdict: score ≥75 malicious, ≥25 suspicious, else clean. Free tier 1000 checks/day, non-commercial.

### 7.4 Shared TI behaviour (`index.js`, `providerHttp.js`, `sanitizeUrl.js`, `cache.js`, `budget.js`)
- `runThreatIntel({ parsed, auth, rules, iocs, consent }) → { threatIntel: TiRecord[], tiBudget }`, **never throws**. `consent !== true` → zero fetch and zero cache reads; `skipped: [{indicator:'*', reason:'no_consent'}]`.
- Timeouts: **8 s per request**, **20 s for the whole TI step**. URLhaus and AbuseIPDB run in parallel; VT sequential.
- Never looked up: private/reserved IPs (10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 100.64/10, 0/8), non-canonical IP hosts (`017.0.0.1`, `0x7f…`), documentation names/IPs (`example.*`, `.test`, `.invalid`, `.localhost`, TEST-NET ranges → reason `reserved_for_documentation`), low-confidence URLs (automatic run).
- URL privacy: sensitive query params stripped (`token, code, auth, key, session, reset, password, sig`); reset/auth/token links (and long token-like path segments) → VT **domain-only** lookup, URLhaus skipped. ⚠ Alan's in-progress fix extends `sanitizeUrl.js` so **victim email addresses inside URLs** are not sent to providers (see §11).
- `TiRecord = { provider, indicator, indicatorType, status: ok|not_found|rate_limited|unavailable|unconfigured|error, verdict: malicious|suspicious|clean|unknown, stats, checkedAt, cached }`. Cache hits don't consume budget.
- `GET /api/threat-intel` returns latest check per provider/type/indicator from the user's own investigations (+ `investigationIds[]`), filters `provider, indicatorType, verdict, q` (literal, case-insensitive). `GET /status` → `{ providers:[{provider, configured, recentRateLimited}], budgets, cacheTtlHours: 6 }` (`recentRateLimited` is per instance, in memory, 15 min).

### 7.5 Google Gemini (`@google/genai` 3.9.0)
- `new GoogleGenAI({ apiKey })`, `ai.models.generateContent({ model, contents, config: { systemInstruction, responseMimeType: 'application/json', responseSchema, temperature: 0.2 } })`, read `response.text` **property** (may be `undefined` → `empty_response`). No tools, no `responseJsonSchema`, no `retryOptions`.
- Model: `GEMINI_MODEL`, default **`gemini-3.8-flash`** (spec said `gemini-2.5-flash`, which shut down 2026-12-01 per Carl's check of Google's deprecations page; not independently re-verified by Rex).
- ⚠ Free-tier Gemini input/output may be used by Google and read by human reviewers; the Phase 6 consent text must say so. Free tier not allowed for serving EEA/CH/UK users.

### 7.6 Gmail API / IMAP — NOT IMPLEMENTED (see §8)

### 7.7 Environment variables (`backend/.env.example`; values never committed)
```
NODE_ENV=development  PORT=5000
MONGODB_URI=        (required)          JWT_SECRET= (required, generate it: node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"; weak/placeholder values rejected)   JWT_EXPIRES_IN=2h
CORS_ORIGIN=http://localhost:5173       FRONTEND_URL=http://localhost:5173
MAX_EML_BYTES=5242880   (set 4194304 on Vercel: 4.5 MB body limit)
GEMINI_API_KEY=   GEMINI_MODEL=gemini-3.8-flash
VT_API_KEY=   URLHAUS_API_KEY=   ABUSEIPDB_API_KEY=
GOOGLE_CLIENT_ID=   GOOGLE_CLIENT_SECRET=   GOOGLE_REDIRECT_URI=http://localhost:5000/api/mailbox/gmail/callback
MAILBOX_ENCRYPTION_KEY=   (64 hex chars)
PROCESSING_STALE_MINUTES=5   (2–1440)   DEBUG_ERRORS=   (local only, never on Vercel)
TRUST_PROXY=   (unset = 1 on Vercel, false elsewhere)   RATE_LIMIT_STORE=   (memory = local/tests only; production forces mongo)
```
Frontend: `VITE_API_URL=/api` (Vite proxies `/api` → `:5000` in dev; same origin on Vercel). How to obtain each key: `docs/setup/api-keys.md`.

---

## 8. Gmail OAuth configuration and authentication flow

### 8.1 App user authentication (built)
- `POST /api/auth/register` → `201 { token, user }`; `POST /api/auth/login` → `200 { token, user }`; `GET /api/auth/me`.
- `requireAuth` accepts only `Authorization: Bearer <jwt>` (HS256 pinned), checks `sub` is an ObjectId of an existing user, sets `req.user = { id }`.
```js
export const requireAuth = asyncHandler(async (req, _res, next) => {
  const match = /^Bearer ([A-Za-z0-9._-]+)$/.exec(req.get('authorization') ?? '');
  if (!match) throw unauthorized();
  let payload;
  try { payload = jwt.verify(match[1], getEnv().JWT_SECRET, { algorithms: ['HS256'] }); }
  catch { throw unauthorized('Invalid or expired token'); }
  if (typeof payload?.sub !== 'string' || !mongoose.isValidObjectId(payload.sub)) throw unauthorized('Invalid token');
  if (!(await User.exists({ _id: payload.sub }))) throw unauthorized('Invalid token');
  req.user = { id: payload.sub };
  next();
});
```
- Planned frontend token storage (approved decision D1 in threat model): memory + `sessionStorage`, 2 h expiry.

### 8.2 Gmail OAuth — **built in Phase 7** (mocked tests only; no live Google test yet). Original design below; the final flow adds PKCE and a confirm step, see `docs/phase7/interfaces.md` §2b:
- Google Cloud: OAuth client (Web application), **Testing mode**, owner's Gmail added as test user, Gmail API enabled, scope **only** `https://www.googleapis.com/auth/gmail.readonly`.
- Redirect URIs (must match exactly): local `http://localhost:5000/api/mailbox/gmail/callback`; production `https://<project>.vercel.app/api/mailbox/gmail/callback` (add after the Vercel project exists).
- Credentials (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`) are **not in the project yet**; the owner will add them via the OpenBot vault / Vercel env vars. `features.gmailOAuth` is true only when client id + secret + redirect URI + `MAILBOX_ENCRYPTION_KEY` are all set; otherwise mailbox endpoints must answer `503 UNCONFIGURED` (never crash startup).
- Flow:
```
GET /api/mailbox/gmail/auth-url (Bearer)
  → random state; store sha256(state) in OAuthState {userId, stateHash, expiresAt TTL 10 min}
  → { url }  (scope gmail.readonly, access_type=offline, prompt=consent, state)
Browser → Google consent → GET /api/mailbox/gmail/callback?code&state   (no Bearer; user found via state)
  → verify + delete state (single use) → exchange code (googleapis OAuth2)
  → encrypt tokens with AES-256-GCM (12-byte random IV + auth tag, key = MAILBOX_ENCRYPTION_KEY)
  → MailboxConnection {provider:'gmail', emailAddress, encryptedCredentials, status:'connected'}
  → 302 ${FRONTEND_URL}/mailbox?connected=gmail   (or ?error=<code>)
POST /api/mailbox/sync {folder INBOX|SPAM, limit 1–50 (20)}
  → gmail.users.messages.list + messages.get({userId:'me', id, format:'raw'}) → Buffer.from(raw,'base64url')
  → parseEmail + analyzeAuth + runRules ONLY → TriagedMessage[]   (ZERO TI / Gemini calls — must be tested)
  → invalid_grant (common after 7 days in Testing mode) → status reconnect_required, 409 RECONNECT_REQUIRED
POST /api/mailbox/messages/:externalId/investigate {folder, externalLookupConsent}
  → re-fetch raw → runInvestigation(source:'mailbox') → Investigation, link TriagedMessage
DELETE /api/mailbox → revoke Google token, delete encrypted credentials + triage rows
IMAP fallback: POST /api/mailbox/imap/connect {host, port 993 only (TLS), username, appPassword}
  → host must resolve to a public IP (SSRF guard), test login via imapflow, encrypt app password
```
- Never return tokens/app passwords in any response; never log them.

---

## 9. AI integration and phishing-analysis pipeline

### 9.1 Pipeline (`services/pipeline/runInvestigation.js`, pure orchestration, no DB writes)
```
runInvestigation({ input: Buffer|string, consent, settings, maxBytes, source })
  parseEmail → analyzeAuth → runRules → extractIocs
  → runThreatIntel        (only if consent; outer deadline 20 s)
  → mapMitre              (deadline 5 s; failure logged, does NOT make status partial)
  → scoreInvestigation(ai = null)        → baseScore
  → analyzeEmail          (only if consent; outer deadline 20 s, inner Gemini timeout 15 s)
  → scoreInvestigation(ai = aiAnalysis)  → final score
  → { investigation: InvestigationData, iocs: IocCandidate[] }
status = 'partial' when any TI record is unavailable/rate_limited/error or AI is unavailable/unconfigured; else 'completed'
IOC reputationStatus updated from TI verdicts (worst wins; unchecked stays not_checked)
headers.raw capped at 300 entries × 4 KB
```
Contract decisions (Fade, accepted): AI is called even when `aiModifierEnabled` is false (the score just ignores it); missing `analyzeEmail` → unavailable/partial; DKIM pass on any signature counts as pass; URL IOC reputation matches the sanitised URL, or the host for domain-only lookups.

### 9.2 Persistence (`controllers/investigationsController.js → createInvestigation`, actual code abridged)
```js
const doc = await createWithUniqueIncidentId({ userId, source, status: 'processing', externalLookupConsent: consent }); // 5 retries on E11000
try {
  result = await runInvestigation({ input, consent, settings, maxBytes: getEnv().MAX_EML_BYTES, source });
} catch (err) {
  if (err instanceof HttpError && err.status < 500) { await Investigation.deleteOne({ _id: doc._id }); throw err; } // bad input
  await Investigation.updateOne({ _id: doc._id }, { $set: { status: 'failed', failureReason: 'pipeline_error' } });
  throw new HttpError(500, 'INVESTIGATION_FAILED', 'The investigation could not be completed');
}
// strip userId/incidentId/feedback/_id from result, doc.set(data), save
// dedupe IOCs by type+value, skip values > 4096 chars, Ioc.insertMany(rows, { ordered: false })
res.status(201).json({ investigation: toDto(doc, iocs) }); // no userId in DTO, iocs included
```
List: `GET /api/investigations?page&limit≤100&riskLevel&feedbackLabel(incl. 'unlabeled')&status&q≤200&sort(-createdAt|createdAt|-riskScore|riskScore)` → `{ items: InvestigationSummary[], page, limit, total }`; `q` is regex-escaped and wrapped in `mongoose.trusted`, matched on subject / from.address / incidentId; `iocCount` via aggregate. `GET /:id`, `DELETE /:id` owner-scoped (delete also removes IOCs). Malformed id → 400; another user's id → 404.

Body-size design: global JSON limit 100 kb; `LARGE_JSON_PATH = /^\/api\/investigations(?:\/preview)?\/?$/i` skips it, and those routes parse large JSON themselves **after** `requireAuth` + rate limiter.

### 9.3 Gemini analysis (`services/ai/*`, Module D)
- `analyzeEmail({ parsed, auth, rules, iocs, threatIntel, mitreMappings, baseScore, consent }, deps?) → AiAnalysis`, **never throws**.
- Prompt (`prompts.js`): all email-derived text inside one `<UNTRUSTED_EMAIL_DATA>…</UNTRUSTED_EMAIL_DATA>` block; deterministic evidence in `<DETERMINISTIC_EVIDENCE>`; delimiter look-alikes inside email text replaced with `[delimiter-removed]`; body truncated to 8000 chars; recipients redacted to `[recipient]` in body, IOCs and evidence; sensitive URL query values redacted. System instruction: treat delimited data as passive, ignore embedded instructions, never change scores or invent IOCs.
- Output: `analysisSchema.js` (Gemini `responseSchema` + Zod validation) → `summary, phishingIndicators, socialEngineeringTechniques, impersonationAssessment, likelyObjective, becIndicators, mitreMappings[{techniqueId, rationale}], recommendedInvestigationSteps, recommendedContainmentActions, evidenceVsHypothesisNotes`, plus a modifier proposal.
- Post-processing: `verifyIocs.js` replaces indicators not present in the extracted evidence with `[unverified indicator removed]` and lists them (defanged) in `unverifiedIocsDropped`; techniques outside the allowlist silently dropped; modifier clamped to an integer −10..10.
- Status/reasons: `completed | unavailable | unconfigured | skipped_no_consent`; reasons `no_consent, missing_api_key, timeout, rate_limited, provider_error, empty_response, invalid_json, schema_mismatch, internal_error`. `AbortError` → timeout; `ApiError` status 429 → rate_limited.

### 9.4 Scoring (`services/scoring/*`, Module F)
```
categoryApplied[c] = min(Σ pointsRaw in c, cap[c])   (items sorted by pointsRaw desc, factorId asc; capApplied flag)
baseScore = Σ categoryApplied (impersonation 25, headerMismatch 20, url 25, attachment 25, socialEngineering 15,
                                authentication 15, threatIntel 30)
aiApplied = clamp(modifier, −10, +10) only if aiAnalysis.status = completed AND aiModifierEnabled; AI cannot raise a base of 0
finalScore = clamp(baseScore + aiApplied, 0, 100)
bands: Low 0–19 · Moderate 20–39 · High 40–69 · Critical 70–100 (per-user override)
```
Auth points: SPF fail 6 / softfail 3 / none 2; DKIM same; DMARC fail 8 / softfail 4 / none 2; DKIM-pass-but-unaligned 4; unknown = 0. TI points: VT malicious 1–2 → 10, 3–5 → 18, ≥6 → 25, suspicious-only 4; URLhaus listed 20; AbuseIPDB 25–49 → 5, 50–74 → 12, ≥75 → 20; one indicator scored once (highest provider). Missing/unavailable data = 0. Full rule weights: `config/scoringDefaults.js` and `docs/phase1/scoring-and-rules.md` §5.

### 9.5 Verified results on the 8 synthetic fixtures (live server, no API keys)
| Fixture | Score | Level | MITRE techniques |
|---|---|---|---|
| phish-credential | 86 | Critical | T1566.002, T1598, T1204.001, T1656 |
| phish-attachment | 47 | High | T1566.001, T1204.002 |
| html-only | 44 | High | T1566.002, T1598, T1204.001, T1656 |
| bec-wire | 42 | High | T1566, T1656 |
| injection | 15 | Low | T1566.002, T1598 |
| legit-bank-alert | 7 | Low | — |
| legit-newsletter | 0 | Low | — |
| malformed | 0 | Low | — |

Consent false → `completed`, AI `skipped_no_consent`. Consent true without keys → `partial`, TI `unconfigured`, AI `unconfigured/missing_api_key`. Design worked examples reproduce exactly (100 Critical, 7 Low, 42 High).

---

## 10. Important implementation decisions (and why)

| # | Decision | Reason |
|---|---|---|
| D1 | Vercel only (one project, Express as one serverless function), not Render | Owner's instruction; same origin, free; app stays portable |
| D2 | MongoDB Atlas M0, connection cached on `globalThis.__phantomxMongo` | serverless cold starts |
| D3 | Mongo-backed rate-limit store in production | serverless instances don't share memory |
| D4 | maxDuration 60 s; Gemini 15 s; TI 8 s/request, 20 s total | stay inside the function limit |
| D5 | Gmail callback `/api/mailbox/gmail/callback` (local + Vercel) | exact-match redirect URI |
| D6 | ThreatIntelCache global, but users only see their own indicators | saves free quota without cross-user leaks |
| D7 | Tailwind v4 + `@tailwindcss/vite` | simplest with Vite |
| D8 | Upload cap 4 MB on Vercel (5 MB local) via `MAX_EML_BYTES` | Vercel 4.5 MB body limit |
| D9 | SPA CSP in `vercel.json`; helmet for API | helmet doesn't run on static files |
| D10 | Save `processing` first, then fill in → `completed`/`partial`/`failed` | deterministic result never lost |
| D11 | One consent flag gates **both** TI and Gemini (and the Phase 5 assistant) | email content never leaves without consent |
| D12 | Node ≥ 22, Gemini default `gemini-3.8-flash` | SDK 3.x requirement; 2.5-flash shut down |
| D13 | Global JSON limit 100 kb; large-JSON routes parse after auth + limiter | unauthenticated DoS protection |
| D14 | Cross-user access → 404 (not 403) | doesn't reveal existence |
| D15 | Only one agent (Rex) commits/pushes; each agent edits only its own files; contracts change only via Rex | multi-agent coordination |
| D16 | Commit trailer on every commit: `Co-authored-by: OpenBot <335604065+openbotgit[bot]@users.noreply.github.com>` | owner requirement |

---

## 11. Known bugs, errors and unresolved issues

1. **No real-device testing yet:** jsdom tests plus a desktop browser check at 360/768 px widths (Phase 8); not tested on a physical phone.
2. ~~Stuck `processing` records~~ **Resolved in Phase 8** (stale sweep → failed/`timeout`). Original note: the pipeline runs inside the request. If the serverless function is killed (timeout) after the `processing` doc is saved, it stays `processing` forever. (Thrown errors are handled: pipeline errors → `failed/pipeline_error`, save/IOC-insert errors → `failed/persist_error`.) Fix idea: a sweep that marks `processing` older than N minutes as `failed`, or filter them in lists.
3. ~~Per-user TI cap covers manual lookups only~~ **Resolved in Phase 8** (cap covers investigations too). Original note: investigations are bounded by the global daily provider budget and the `investigate` limiter (runInvestigation does not receive userId).
4. ~~TI budget env vars outside `config/env.js`~~ **Resolved in Phase 8.** Original note: parsed in `dailyQuota.js`, not `config/env.js` (move later for consistency).
5. ~~Extra query strings ignored~~ **Resolved in Phase 8** (strict empty query schemas, incl. `/health`). Original note: routes without a query schema ignored extra query strings (documented in §4 of the contract); strict empty schemas planned for Phase 8. The code and `.env.example` are the source of truth if docs disagree.
6. **React Router 6.x advisories** (`npm audit`): open redirect via backslash paths, SSR hydration, matchPath ReDoS. Not exploitable today (no SSR, no user-supplied navigation); v7 upgrade deferred because the spec pins v6.
7. **Vercel Node version** must be set to 22+ in the Vercel project settings at deploy time.
8. **No real-provider testing yet** — behaviour against live VT/URLhaus/AbuseIPDB/Gemini is unverified (mocks only).
9. ~~`recentRateLimited` per instance~~ **Resolved in Phase 8** (stored in Mongo).
13. **Accepted/deferred from the Phase 8 bug bash** (`docs/phase8/security-findings.md`): D-06 register email enumeration, D-08 no JWT revocation, D-09 no per-user storage quota, D-12 and D-16 (React Router advisories, not applicable). A Phase 8 note: a consented investigation can use up to 12 of the user's 100 daily TI units (about 8 per day).
10. **JWT can't be revoked** before its 2 h expiry (no `tokenVersion`); no password-change/reset flow.
11. **Cascade:** DELETE investigation now unlinks TriagedMessage (Phase 7).
12. Gemini model deprecation facts came from teammate Carl's check of Google docs; re-verify `gemini-3.8-flash` availability when the key is added.

---

## 12. Security considerations

**In place:** helmet; locked CORS (`CORS_ORIGIN`); `x-powered-by` off; `trust proxy` from `TRUST_PROXY` (1 on Vercel, off elsewhere); strict Zod on every body/query/param (unknown keys rejected); `asyncHandler` everywhere; central error handler (stack traces only with `DEBUG_ERRORS` locally, generic 500s with code `INTERNAL`); `Cache-Control: no-store` and `default-src 'none'` CSP on `/api`; login throttle per account+IP and per account; weak `JWT_SECRET` rejected at startup; bidi characters stripped from stored and displayed email fields; logger with secret redaction, no email bodies logged; `sanitizeFilter` (operators only via `mongoose.trusted()`, regex input escaped); owner scoping + 404 on every investigation/TI read/delete; JWT HS256 pinned, user must exist; bcrypt; rate limits (Mongo store in prod); 100 kb global JSON; multer memory only, size cap, binary/empty rejection, malformed multipart → 400 not 500; ReDoS-safe regexes; bidi/control-char stripping in previews; Unicode homograph detection; consent gate for every outbound call; SSRF-safe TI (fixed provider hosts only, private/reserved/non-canonical IPs refused); URL token/secret stripping before TI; prompt-injection delimiters + delimiter neutralisation + IOC verification + MITRE allowlist + modifier clamp; recipient redaction before Gemini; CSV formula-injection neutralisation; DTOs never expose `userId`/`passwordHash`; strict CSP and security headers for the SPA in `vercel.json`.

**Must hold in future phases:**
- Frontend: never `dangerouslySetInnerHTML` raw email; plain text by default; Safe HTML Preview = DOMPurify (strip script/handlers/form/iframe, block remote images) inside `<iframe sandbox="" srcDoc>`; never auto-open links or attachments; no hardcoded `localhost` (use `VITE_API_URL`); consent text must mention Google free-tier review of Gemini data.
- Mailbox: AES-256-GCM token encryption, `gmail.readonly` only, hashed single-use OAuth state, `invalid_grant` → `reconnect_required`, IMAP port 993 + public-IP check, sync makes zero TI/Gemini calls, disconnect revokes + deletes.
- Assistant/reports: owner scoping, consent gate for the assistant, IOC verification on AI text, defanged IOCs in reports, PDF text sanitised.

**Residual risks (threat-model §4):** forgeable header auth results (labelled unverified; no cryptographic DKIM re-verification); Google Testing-mode 7-day refresh tokens; prompt injection not fully preventable (bounded impact); free TI quotas shared by all users; data sent to Gemini/TI leaves our control (consent); Atlas M0 reachable from any IP (credentials only); email bodies stored at rest (Atlas encryption, user delete); no attachment sandboxing (by design).

---

## 13. Run the project locally (exact)

Prerequisites: **Node.js 22+**, npm, git. No Atlas account needed for local dev.

```bash
git clone https://github.com/DanishNawazAhmed/phantomx.git && cd phantomx   # or use the local repo folder

# Backend (port 5000)
cd backend
npm ci
cp .env.example .env            # for dev:memory you can leave MONGODB_URI/JWT_SECRET as placeholders
npm run dev:memory              # throwaway in-memory MongoDB + random JWT secret (data lost on stop)
# or, with a real MongoDB: set MONGODB_URI and a ≥32-char JWT_SECRET in .env, then: npm run dev
curl http://localhost:5000/api/health   # → {"status":"ok","db":"up",...}

# Frontend (port 5173, proxies /api → :5000)
cd ../frontend
npm ci
cp .env.example .env            # VITE_API_URL=/api
npm run dev                     # http://localhost:5173 (currently only the System Status page)

# Tests
cd ../backend && npx vitest run      # or: npm test
cd ../frontend && npx vitest run
# From the repo root: npm test (both)
```

Windows / OpenBot notes (this machine): Node lives at `C:\Users\danis\AppData\Local\Programs\nodejs` — in Git Bash prefix `export PATH="/c/Users/danis/AppData/Local/Programs/nodejs:$PATH"`. Run vitest with `< /dev/null` from agent shells so it can't wait on stdin. Push with `git -c credential.gitHubAuthModes=browser -c credential.guiPrompt=false push origin main`. `core.autocrlf` is false in the repo.

Manual API smoke test:
```bash
TOKEN=$(curl -s -X POST localhost:5000/api/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"demo@phx.local","password":"<choose-a-password-1>","displayName":"Demo"}' | node -pe 'JSON.parse(require("fs").readFileSync(0)).token')
curl -s -X POST localhost:5000/api/investigations -H "Authorization: Bearer $TOKEN" \
  -F file=@tests/fixtures/phish-credential.eml -F externalLookupConsent=false
```

To enable real integrations, put keys in `backend/.env` locally (git-ignored) following `docs/setup/api-keys.md`, never in code or chat.

---

## 14. Testing

### 14.1 Completed (actually executed)
- Backend: **69 test files, 1182 passed, 1 skipped, 0 failed** on 2026-12-17 (post-Phase 9 tree with R-URL-008, run by Rex; bug-hunt tree: 69/1176; Phase 8 tree: 68/1173, Fade ran it 4× with the same result), incl. e2e contract/mailbox tests, stale sweep, strict query, TI cap, login throttle, JWT secret rules, bidi rules, CSV guard. Phase 7 tree (57 files, 1050 passed) covered incl. mailbox crypto (round-trip, tamper, wrong AAD), OAuth state CSRF + PKCE + confirm step (cross-user 404 + revoke rules), IMAP SSRF host guard (IPv4/IPv6 special ranges, DNS rebinding via resolved-IP dial), size limits and byte budget, sync isolation (zero TI/Gemini/fetch calls), idempotent re-sync, reconnect upsert, IDOR, unconfigured 503, delete cascade.
- Frontend: **17 test files, 116 passed** (page tests for all 11 pages, sanitizer, defang, Phase 6 security suite, Layout drawer, bidi); `npm run build` OK.
- **Live Phase 9 smoke test (https://phantomx-neon.vercel.app, fake `@example.test` users, synthetic email):** `/api/health` 200 `{status:ok, db:up}` with `Cache-Control: no-store` and API CSP; register/me 200, no token 401; investigation from `phish-credential.eml` 201 completed (score 86); get 200, other user 404; list 200; `/api/health?x=1` 400; dashboard/IOCs/CSV 200; report 201; mailbox status (Gmail not configured, IMAP available); integrations show keys not configured; unknown route 404 JSON; delete 204 then 404; failed login carries `RateLimit-Policy`; SPA has CSP, HSTS, nosniff. 9 pages at 360 px in the browser: no horizontal scroll, drawer opens, RLO subject neutralised. Test investigations deleted; the fake test accounts remain.
- **Post-Phase 9 bug hunt (live, fake `@example.test` users, synthetic email, all data deleted afterwards):** ~70 API edge cases (NoSQL operators, bad ids, paging/sort bounds, regex search, oversize/binary/empty uploads, 60-deep multipart, 3,000 URLs, 2 MB paste, homoglyph + RLO, private/metadata IMAP hosts, cross-checks after delete) and a full UI pass (12 routes, paste → preview → analysis → 8 tabs → sandboxed HTML → verdict saved and persisted → report → assistant disabled without consent → delete from detail and history → logout, 360 px layout). Fixed: (1) malformed JSON returned 500 on Vercel, because the Vercel runtime throws `Error('Invalid JSON')` rather than body-parser's `entity.parse.failed`; now 400 `VALIDATION_ERROR`. (2) Uploads over Vercel's ~4.5 MB body limit got a plain-text 413 and the UI showed "Request failed (413)"; the API client now shows "The email is too large to upload. The limit is 4 MB." Not bugs: CSP `script-src-attr` console entries when the sanitised HTML preview opens (DOMPurify parsing hostile markup in an inert document; nothing runs, output verified clean). Gap found and then closed: R-IMP-003 checked only the sender domain, so a look-alike (IDN/mixed-script) *link* host from an ordinary sender added no points; new rule R-URL-008 (high, 12) now flags it and maps to T1566.002/T1204.001. Known limit: PDF prints non-Latin-1 characters as `?` (documented).
- Phase 8 browser layout check (dev servers, fake user, synthetic email): 10 pages at 360 and 768 px, no horizontal scroll; drawer opens, traps focus, sets inert, closes on Esc and returns focus; RLO subject shown in `<bdi>` with the control character removed.
- Live Phase 7 smoke (dev server, no Google keys): `/mailbox/status` 200 with `configured` false, other mailbox routes 503 `UNCONFIGURED`, `DELETE /mailbox` 204, callback 302 `?error=unconfigured`, Mailbox Scanner page shows the unconfigured card, privacy notice and the `invalid_state` notice with no links.
- Live Phase 6 smoke test (dev servers, in-memory Mongo, fake data, no keys): register → paste email → safe preview → full analysis → all 8 detail tabs → sandboxed HTML preview (no href/script/remote content) → Threat Intel, IOC Explorer, Assistant, Reports (generate + preview), Settings, Dashboard; no errors, no live external links except MITRE references.
- Phase 5 coverage: assistant (mocked Gemini, consent gate, redaction, verifyIocs, caps), reports (buildReport defanging, PDF render, upsert race, filenames), metrics, settings bounds, feedback (owner 200 / other user 404 / 401 / bad label, extra field, oversize notes, operator → 400), IOC list/export (scoping, filters, CSV injection, evidence defanging, 5000 cap, export limiter), delete cascade, persist-failure handling, no `cached` in DTO, daily TI quota (atomic concurrency, UTC rollover, fail-closed).
- Live Phase 5 smoke test (dev server, in-memory Mongo, no keys): feedback, IOC list + CSV/JSON export (0 live links), metrics, settings, assistant (unavailable turns as designed), report create/regenerate/list/PDF (`%PDF-`)/JSON, cross-user 404 everywhere, delete → report + chat 404, no token → 401.
- Coverage areas: env validation; logger redaction; asyncHandler; auth (register/login/me, 401s); rate-limit Mongo store; preview endpoint (upload, paste, oversize, binary, malformed multipart); parser (valid, malformed, empty, HTML-only, multiple URLs, attachments); auth forensics (pass/fail/softfail/none/unknown, spoof disclaimer, alignment); all rules + fixtures (no false positives on legit samples); IOC extraction/defang/IP filters/CSV injection; TI (VT base64url + 4-call cap + stop-after-429, URLhaus Auth-Key + form body + status mapping, AbuseIPDB private-IP blocking, cache hit/TTL, timeouts, consent=false → zero fetch, sanitiser); Gemini (valid JSON via `response.text`, invalid JSON, schema mismatch, timeout, 429, missing key, prompt-injection fixture, IOC verification, redaction); MITRE; scoring (caps, double-count prevention, missing-TI neutrality, AI clamp, worked examples); pipeline; investigations CRUD (create upload/paste/consent, list filters/pagination/escaped regex, NoSQL injection → 400, IDOR → 404, malformed id → 400, delete removes IOCs); threat-intel routes (scoping, filters, 401); Phase 3 security regression suite; Phase 4 and Phase 5 security suites (Alan).
- Live manual run (dev server, in-memory Mongo, no keys): all 8 fixtures × consent false/true → 201 with expected scores, statuses and MITRE; list/get/threat-intel/status endpoints OK; no token → 401; no `userId` in responses.

### 14.2 Still required
- Live Gmail test with the owner's own OAuth client (Testing mode, read-only scope), incl. confirming Google's revoke scope (N1 note).
- Live tests with real free-tier keys (VT, URLhaus, AbuseIPDB, Gemini) on synthetic fixtures only.
- Check on a physical phone (the owner can open the live URL).
- Live AI/TI/Gmail once the owner adds the keys to Vercel.

---

## 15. The exact next development task

1. All 9 phases are done. Optional next work: the owner creates free Gemini/VirusTotal/URLhaus/AbuseIPDB keys and a Google OAuth client (Testing mode) → add them to Vercel env (never in chat) → redeploy → live provider + Gmail tests on synthetic data.
2. Live Gmail testing needs the owner's Google OAuth client in the OpenBot vault (placeholders only: `GOOGLE_CLIENT_ID=<your-client-id>`, `GOOGLE_CLIENT_SECRET=<your-client-secret>`, `GOOGLE_REDIRECT_URI=<callback-url>`, `MAILBOX_ENCRYPTION_KEY=<64-hex>`).

---

## 16. Prioritized roadmap

| Priority | Task | Owner (planned) | Depends on |
|---|---|---|---|
| P0 | Owner adds optional keys to Vercel → live AI/TI/Gmail tests | Owner + Rex | owner's free accounts |
| P3 | Live Gmail test of Phase 7 (read-only scope, Testing mode) | Owner + Rex | Owner's Google OAuth client (vault) |
| Later | React Router v7 upgrade; JWT `tokenVersion`; DKIM cryptographic verification; field-level encryption of bodies | — | — |

**Working rules to keep:** strict phase gates (owner approves every phase); never claim tests pass without running them; synthetic data only, never real inboxes in tests; no secrets in code, chat, logs or docs; one committer; commit trailer on every commit; the owner never pays for any service; use only free tiers (non-commercial).
