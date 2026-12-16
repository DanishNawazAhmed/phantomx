# PHANTOMX — Phase 1: Architecture & Contracts

Status: **Approved** (Phase 1 design, approved by Danish; implemented through Phase 4, Phase 5 in progress). Runtime: Node.js >=22. Current project status lives in `docs/HANDOFF.md`.
Companion docs: `scoring-and-rules.md` (rule catalogue + scoring weights, Fade), `threat-model.md` (security threat model, Alan).

---

## 0. Decisions & deviations from SPEC.md

| # | Decision | Why |
|---|---|---|
| D1 | **Deploy on Vercel only** (Danish's instruction): one Vercel project. Frontend = Vite static build. Backend = the same Express app exported from `backend/src/app.js`, wrapped by `api/index.js` as one Vercel Node serverless function serving `/api/*`. | Same origin in production (no CORS issues), one deploy, free tier. The spec mentions Render; the Express app stays **portable**: `backend/src/server.js` calls `app.listen(5000)` for local dev and would run unchanged on Render. |
| D2 | **MongoDB Atlas M0 (free)** as the database. | Serverless functions cannot host MongoDB. Connection is cached across warm invocations (`globalThis.__mongoose`). |
| D3 | `express-rate-limit` uses a **MongoDB-backed store** in production (Vercel instances do not share memory); in-memory store locally/tests. | Per-instance memory limits are ineffective on serverless. Final choice confirmed in `threat-model.md`. |
| D4 | Vercel function `maxDuration: 60` s. Gemini capped at 15 s, each TI call at 8 s, TI calls run in parallel per provider within budgets. | Investigation must finish inside the function limit. |
| D8 | **Upload cap 4 MB in production** (`MAX_EML_BYTES`, default 5 MB locally). | Vercel rejects request bodies over 4.5 MB, so the spec's 5 MB cannot be reached there (Alan, threat model). |
| D9 | **Content-Security-Policy for the SPA is set in `vercel.json` headers**; `helmet()` covers the API responses. | Helmet only runs on the Express function, not on static files. |
| D10 | Investigation is saved first with deterministic results (`status: processing`), then TI/AI fill in → `completed` or `partial`. | A slow provider can never lose the deterministic result. |
| D11 | `externalLookupConsent` gates **both** threat-intel lookups **and** Gemini. | Email content never leaves the server without the user's consent. |
| D5 | Gmail OAuth callback in production: `https://<project>.vercel.app/api/mailbox/gmail/callback`; locally `http://localhost:5000/api/mailbox/gmail/callback` (matches Danish's Google Cloud setup notes). | Redirect URI must match character for character. |
| D6 | `ThreatIntelCache` is a **global** cache keyed by `provider + indicatorType + indicator` (public reputation data, not user-owned). Users only ever **see** cache rows for indicators that appear in their own investigations or their own manual lookups. | Saves free-tier quota without leaking one user's IOCs to another. |
| D7 | Tailwind CSS **v4** with `@tailwindcss/vite` (no `tailwind.config.js`, no `npx tailwindcss init`). | Spec allows either; v4 is simplest with Vite. |

---

## 1. System architecture

```mermaid
flowchart LR
  subgraph Browser
    UI[React 18 + Vite SPA<br/>Tailwind v4, Recharts, DOMPurify]
  end
  subgraph Vercel
    STATIC[Static frontend /]
    FN[api/index.js → Express app<br/>helmet · rate-limit · zod · JWT]
  end
  subgraph Backend services
    EMAIL[email: multer memory + mailparser]
    AUTHF[header/auth forensics]
    DET[detection rules]
    IOC[IOC extractor]
    TI[threat-intelligence<br/>VT · URLhaus · AbuseIPDB]
    AI[ai: @google/genai]
    MITRE[MITRE mapper]
    SCORE[scoring engine]
    REP[reports: pdfkit]
    MBX[mailbox: googleapis · imapflow]
  end
  DB[(MongoDB Atlas)]
  UI -->|HTTPS, Bearer JWT| FN
  UI --> STATIC
  FN --> EMAIL --> AUTHF --> DET --> IOC
  IOC --> TI --> MITRE --> SCORE
  SCORE --> AI
  FN --> REP
  FN --> MBX
  FN <--> DB
  TI -->|consent only, sanitized URLs| EXT1[VirusTotal v3 / URLhaus v1 / AbuseIPDB v2]
  AI -->|delimited untrusted data| GEM[Gemini API]
  MBX -->|gmail.readonly / IMAP TLS| MAIL[Gmail API / IMAP server]
```

### Investigation pipeline (one request, `POST /api/investigations`)

```
.eml / raw text / mailbox raw buffer
  → A  parse (mailparser.simpleParser, in memory, SHA-256 attachments)
  → C  auth & header forensics (SPF/DKIM/DMARC, alignment, Received hops)
  → B  rule engine (pure functions → ruleResult[])
  → G  IOC extraction (dedupe, defang, private-IP exclusion)
  → E  threat intel   (ONLY if externalLookupConsent = true; budgets VT 4 / URLhaus 5 / AbuseIPDB 3; 6 h cache)
  → H  MITRE mapping  (evidence-based, allowlist only)
  → F  deterministic score (0–100 + scoreBreakdown)
  → D  Gemini analysis (ONLY if consent; 15 s; never changes deterministic score, only the bounded ±10 aiModifier)
  → persist Investigation + Ioc[] → respond
```

Failure of E or D never fails the investigation: affected parts are marked `unavailable` / `unconfigured` / `skipped_no_consent` and contribute 0 points.

### Mailbox two-stage triage (Module L)

```
Stage 1  POST /api/mailbox/sync      → fetch ≤20 (max 50) raw msgs → A + C + B only → TriagedMessage[]  (zero TI / Gemini calls)
Stage 2  POST /api/mailbox/messages/:externalId/investigate  (user click + consent flag) → full pipeline → Investigation
```

---

## 2. Folder tree

```
phantomx/
├─ api/
│  └─ index.js                    # Vercel entry: export default app (from backend/src/app.js)
├─ vercel.json                    # build frontend, route /api/* → api/index.js, SPA fallback, maxDuration
├─ README.md
├─ docs/                          # SPEC.md, phase1/*, architecture diagram
├─ backend/
│  ├─ package.json                # "type": "module"; scripts: dev, start, test
│  ├─ vitest.config.js
│  ├─ .env.example
│  ├─ src/
│  │  ├─ app.js                   # builds Express app (no listen)
│  │  ├─ server.js                # local dev: connectDb() + app.listen(PORT)
│  │  ├─ config/
│  │  │  ├─ env.js                # zod env schema; fail fast on MONGODB_URI/JWT_SECRET; optional keys → feature flags
│  │  │  ├─ db.js                 # cached mongoose connection, sanitizeFilter = true
│  │  │  ├─ scoringDefaults.js    # weights, caps, bands (from scoring-and-rules.md)
│  │  │  ├─ brands.js             # protected brand list, suspicious TLDs, shorteners
│  │  │  └─ mitre.js              # ATT&CK allowlist (8 techniques)
│  │  ├─ controllers/             # auth, health, investigations, iocs, threatIntel, assistant, reports, metrics, settings, mailbox
│  │  ├─ routes/                  # one router per controller, mounted in app.js under /api
│  │  ├─ middleware/              # requireAuth, validate(zodSchemas), rateLimiters, errorHandler, notFound, upload (multer memory, MAX_EML_BYTES)
│  │  ├─ models/                  # User, Investigation, Ioc, ThreatIntelCache, IncidentReport, AssistantMessage, MailboxConnection, TriagedMessage, OAuthState, RateLimitHit
│  │  ├─ services/
│  │  │  ├─ email/                # parseEmail.js, extractUrls.js, safePreview.js (server-side text preview)
│  │  │  ├─ detection/            # rules/*.js (one file per category), runRules.js, levenshtein.js
│  │  │  ├─ ioc/                  # extractIocs.js, defang.js, ipFilters.js, exportCsv.js
│  │  │  ├─ threat-intelligence/  # virusTotal.js, urlhaus.js, abuseIpdb.js, cache.js, budget.js, sanitizeUrl.js, index.js
│  │  │  ├─ ai/                   # geminiClient.js, analysisSchema.js (zod + responseSchema), prompts.js, assistant.js, verifyIocs.js
│  │  │  ├─ scoring/              # scoreInvestigation.js, bands.js
│  │  │  ├─ mitre/                # mapMitre.js   (spec lists mapping under services; kept as its own folder)
│  │  │  ├─ reports/              # buildReport.js, renderPdf.js
│  │  │  ├─ mailbox/              # crypto.js (aes-256-gcm), gmailConnector.js, imapConnector.js, triage.js
│  │  │  └─ pipeline/             # runInvestigation.js (orchestrates A→D)
│  │  ├─ utils/                   # asyncHandler.js, httpError.js, logger.js (secret redaction), pagination.js
│  │  └─ validators/              # zod schemas per route (auth, investigations, iocs, ti, assistant, reports, settings, mailbox)
│  └─ tests/
│     ├─ fixtures/                # synthetic .eml: phish-credential, phish-attachment, bec-wire, legit-bank-alert, legit-newsletter, malformed, html-only, injection
│     ├─ unit/                    # parser, rules, auth, ioc, scoring, mitre, ti/*, gemini, crypto
│     └─ integration/             # supertest: auth, IDOR, zod, NoSQL injection, investigations, mailbox (mocked)
└─ frontend/
   ├─ package.json                # "type": "module"
   ├─ vite.config.js              # react + @tailwindcss/vite; vitest (jsdom)
   ├─ .env.example                # VITE_API_URL=/api (dev proxy → :5000, prod same-origin)
   └─ src/
      ├─ main.jsx, App.jsx, index.css  (@import "tailwindcss"; theme tokens)
      ├─ layouts/                 # AppLayout (sidebar + topbar), AuthLayout
      ├─ pages/                   # Login, Register, Dashboard, EmailAnalysis, InvestigationResults, ThreatIntel, IocExplorer, History, Assistant, Reports, Settings, MailboxScanner
      ├─ components/              # RiskGauge, ScoreBreakdown, AuthTable, DetectionList, SafePreview, IocTable, TiTable, MitreCards, AiSummary, FeedbackForm, KpiCard, StatusBadge, EmptyState, ErrorState, Spinner
      ├─ hooks/                   # useApi, useAuth, usePagination
      ├─ services/                # api.js (fetch wrapper, VITE_API_URL, Bearer), endpoint modules
      ├─ context/                 # AuthContext
      └─ utils/                   # defang.js, format.js, sanitizeHtml.js (DOMPurify config)
```

---

## 3. Mongoose schemas

All schemas: `{ timestamps: true }`, camelCase, `mongoose.set('sanitizeFilter', true)` globally, `toJSON` transform removes `__v`, maps `_id → id`, and strips any field marked `select: false`.

### 3.1 User
```js
{
  email:        { type: String, required, unique, lowercase, trim, maxlength: 254 },
  passwordHash: { type: String, required, select: false },          // bcryptjs, cost 12
  displayName:  { type: String, required, trim, maxlength: 80 },
  settings: {
    externalLookupDefault: { type: Boolean, default: false },        // consent toggle default
    scoring: {                                                       // per-user overrides of config/scoringDefaults.js
      categoryCaps:   { type: Map, of: Number },                     // e.g. { url: 35 }
      ruleWeights:    { type: Map, of: Number },                     // e.g. { "R-URL-001": 12 }
      bands: { low: { type: Number, default: 19 }, moderate: { type: Number, default: 39 }, high: { type: Number, default: 69 } },
      aiModifierEnabled: { type: Boolean, default: true }
    }
  }
}
```

### 3.2 Investigation
```js
{
  userId:   { type: ObjectId, ref: 'User', required, index },
  incidentId: { type: String, required, unique },                    // "PHX-20261215-7F3A2C"
  source:   { type: String, enum: ['upload','paste','mailbox'], required },
  status:   { type: String, enum: ['processing','completed','partial','failed'], default: 'processing' }, // partial = TI/AI unavailable
  externalLookupConsent: { type: Boolean, required },
  email: {
    subject, messageId, date: Date,
    from:       { name: String, address: String, domain: String },
    to:         [{ name: String, address: String }],
    replyTo:    { name: String, address: String, domain: String },
    returnPath: { address: String, domain: String },
    textBody:   { type: String, maxlength: 200000 },                 // stored for preview/assistant
    htmlBody:   { type: String, maxlength: 500000 },                 // raw; ONLY ever rendered after DOMPurify in sandboxed iframe
    urls: [{ href: String, displayText: String, domain: String, mismatch: Boolean }],
    attachments: [{ filename: String, contentType: String, size: Number, sha256: String }],
    sizeBytes: Number
  },
  headers: {
    raw: [{ key: String, value: String }],                           // all headers, order preserved
    receivedHops: [{ index: Number, from: String, by: String, ip: String, date: Date, raw: String }]
  },
  authResults: {
    spf:   { result: { type: String, enum: AUTH_ENUM }, domain: String, evidence: String },
    dkim:  [{ result: { type: String, enum: AUTH_ENUM }, domain: String, selector: String, evidence: String }],
    dmarc: { result: { type: String, enum: AUTH_ENUM }, policy: String, evidence: String },
    alignment: { returnPathAligned: Boolean, dkimAligned: Boolean, replyToAligned: Boolean },
    disclaimer: { type: String, default: 'Header-Observed (Unverified Independently)' }
  },                                                                  // AUTH_ENUM = pass|fail|softfail|neutral|none|unknown
  detections: [{ ruleId, name, category, severity, weight: Number, evidence: Mixed, description }],
  threatIntel: [{ provider, indicator, indicatorType, status, verdict, stats: Mixed, checkedAt: Date, cached: Boolean }], // `cached` is stored but stripped from every API response (§4.4)
  tiBudget: { virusTotalUsed: Number, urlhausUsed: Number, abuseIpdbUsed: Number, skipped: [{ indicator: String, reason: String }] },
  mitreMappings: [{ techniqueId, name, tactic, confidence: { type: String, enum: ['low','medium','high'] }, supportingEvidence: [String], explanation }],
  riskScore: { type: Number, min: 0, max: 100, required },
  riskLevel: { type: String, enum: ['low','moderate','high','critical'], required, index },
  scoreBreakdown: [{ factorId, category, source: { enum: ['rule','auth','threatIntel','ai'] }, label, pointsRaw: Number, pointsApplied: Number, capApplied: Boolean, justification }],
  aiAnalysis: {
    status: { type: String, enum: ['completed','unavailable','unconfigured','skipped_no_consent'] },
    reason: String,                                                  // e.g. "timeout", "rate_limited", "invalid_json"
    model: String,
    result: {                                                        // zod-validated Gemini JSON
      summary, phishingIndicators: [String], socialEngineeringTechniques: [String],
      impersonationAssessment, likelyObjective, becIndicators: [String],
      mitreMappings: [{ techniqueId, rationale }],                   // filtered to allowlist + evidence
      recommendedInvestigationSteps: [String], recommendedContainmentActions: [String],
      evidenceVsHypothesisNotes: [String]
    },
    unverifiedIocsDropped: [String],                                 // IOCs Gemini mentioned that were not extracted
    confidenceModifier: { type: Number, min: -10, max: 10, default: 0 }
  },
  feedback: {
    label: { type: String, enum: ['confirmed_phishing','false_positive','legitimate','needs_investigation'] },
    notes: { type: String, maxlength: 4000 }, labeledAt: Date
  }
}
// indexes: { userId: 1, createdAt: -1 }, { userId: 1, riskLevel: 1 }, { userId: 1, 'feedback.label': 1 }
```

### 3.3 Ioc
```js
{
  userId: { type: ObjectId, required, index }, investigationId: { type: ObjectId, ref: 'Investigation', required, index },
  value: String, defangedValue: String,
  type: { enum: ['url','domain','ipv4','email','filename','sha256'] },
  sourceLocation: { enum: ['header','body_text','body_html','attachment','received_hop','reply_to','return_path','from'] },
  reputationStatus: { enum: ['malicious','suspicious','clean','unknown','not_checked'], default: 'not_checked' },
  confidence: { enum: ['low','medium','high'] },
  evidence: String
}
// unique index: { investigationId: 1, type: 1, value: 1 };  text-ish search index: { userId: 1, type: 1, value: 1 }
```

### 3.4 ThreatIntelCache (global, TTL 6 h)
```js
{
  provider: { enum: ['virustotal','urlhaus','abuseipdb'] },
  indicator: String,                                                  // sanitized URL / domain / ip / sha256
  indicatorType: { enum: ['url','domain','ipv4','sha256'] },
  status: { enum: ['ok','not_found','rate_limited','unavailable','unconfigured','error'] },
  verdict: { enum: ['malicious','suspicious','clean','unknown'] },     // errors/timeouts are ALWAYS 'unknown', never 'clean'
  stats: Mixed,                                                       // provider fields kept small (e.g. VT last_analysis_stats)
  checkedAt: { type: Date, default: Date.now, expires: 21600 }        // TTL index 6 h
}
// unique index: { provider: 1, indicatorType: 1, indicator: 1 }
// Only status 'ok' and 'not_found' are cached; rate_limited/unavailable are never cached.
```

### 3.5 IncidentReport
```js
{
  userId, investigationId, incidentId,
  generatedAt: Date,
  report: {                                                           // also the JSON export body
    incidentId, generatedAt, emailMetadata, classification, riskScore, riskLevel, scoreBreakdown,
    authenticationTable, detectionFindings, iocs, threatIntelSummary, mitreMappings,
    businessImpact, containmentSteps, remediationSteps,
    confirmedEvidence: [String], suspectedActivity: [String], unavailableData: [String]
  }
}
```

### 3.6 AssistantMessage
```js
{ userId, investigationId, role: { enum: ['user','assistant'] }, content: { type: String, maxlength: 8000 },
  status: { enum: ['ok','unavailable'] , default: 'ok' } }
// index { investigationId: 1, createdAt: 1 }
```

### 3.7 MailboxConnection (one per user)
```js
{
  userId: { type: ObjectId, required, unique },
  provider: { enum: ['gmail','imap'] },
  emailAddress: String,
  encryptedCredentials: { type: { iv: String, authTag: String, ciphertext: String }, select: false }, // aes-256-gcm, 12-byte IV
  imap: { host: String, port: Number },                              // non-secret IMAP settings
  status: { enum: ['connected','reconnect_required','error'] },
  lastError: String,
  lastSyncedAt: Date
}
```

### 3.8 TriagedMessage
```js
{
  userId, connectionId,
  externalMessageId: String,                                          // Gmail id or IMAP UID
  folder: { enum: ['INBOX','SPAM'] },
  sender: { name: String, address: String }, subject: String, receivedAt: Date,
  authSummary: { spf: String, dkim: String, dmarc: String },
  localRiskScore: Number,                                             // rules + auth only
  localRiskLevel: String,
  localDetections: [{ ruleId, name, severity }],
  linkedInvestigationId: { type: ObjectId, ref: 'Investigation', default: null }
}
// unique index { userId: 1, folder: 1, externalMessageId: 1 }; raw message is NOT stored (re-fetched on Deep Investigate)
```

### 3.9 Support collections
- **OAuthState** `{ userId, stateHash, expiresAt (TTL 10 min) }` – CSRF protection for the Gmail callback.
- **RateLimitHit** – store for `express-rate-limit` on Vercel (TTL = window).

---

## 4. API contracts (all JSON, camelCase, base path `/api`)

**Conventions**
- Auth: `Authorization: Bearer <jwt>` (HS256, 2 h expiry, payload `{ sub: userId }`). All routes except `/health`, `/auth/register`, `/auth/login`, `/mailbox/gmail/callback` require it.
- Errors: `{ "error": { "code": "VALIDATION_ERROR" | "UNAUTHORIZED" | "NOT_FOUND" | "RATE_LIMITED" | "PAYLOAD_TOO_LARGE" | "UNSUPPORTED_EMAIL" | "UNCONFIGURED" | "INTERNAL", "message": "…", "details"?: [...] } }`. Stack traces never returned in production.
- Cross-user access returns **404** (does not reveal existence).
- Pagination: query `page` (≥1), `limit` (1–100, default 20) → `{ items: [...], page, limit, total }`.
- Every body/param/query validated by Zod (`.strict()`; unknown keys rejected).
  - Exception (current code): routes that take **no** query parameters have no query schema, so their query string is **ignored**, not rejected: `GET /settings/integrations`, `GET /settings/scoring`, `GET /reports/:id`, `/reports/:id/pdf`, `/reports/:id/json`, `GET`/`DELETE /assistant/:investigationId/messages`, `GET`/`DELETE /investigations/:id`, plus `/health`, `/auth/me` and `/threat-intel/status`. A strict empty query schema for these is planned for Phase 8 QA.

### 4.1 Health & auth
| Method | Path | Request | Response 2xx |
|---|---|---|---|
| GET | `/health` | – | `200 { status: "ok", db: "up"\|"down", version, time }` |
| POST | `/auth/register` | `{ email, password (10–128, letter+number), displayName }` | `201 { token, user: { id, email, displayName } }` |
| POST | `/auth/login` | `{ email, password }` | `200 { token, user }` · `401` generic "Invalid email or password" |
| GET | `/auth/me` | – | `200 { user: { id, email, displayName, settings } }` |

### 4.2 Investigations (Modules A–H)
| Method | Path | Request | Response |
|---|---|---|---|
| POST | `/investigations/preview` | multipart `file` (.eml ≤ MAX_EML_BYTES: 4 MB prod, 5 MB local) **or** JSON `{ rawEmail }` (same cap) | `200 { metadata: { subject, from, to, replyTo, returnPath, date, messageId }, textPreview (first 5 000 chars), hasHtml, urlCount, attachments: [{ filename, contentType, size, sha256 }] }` — parse only, nothing saved, no external calls |
| POST | `/investigations` | multipart `file` + field `externalLookupConsent` ("true"/"false") **or** JSON `{ rawEmail, externalLookupConsent }` | `201 { investigation: InvestigationDTO }` |
| GET | `/investigations` | query `page, limit, riskLevel?, feedbackLabel?, q?` (subject/sender text), `sort? = -createdAt` | `200 { items: [InvestigationSummary], page, limit, total }` |
| GET | `/investigations/:id` | – | `200 { investigation: InvestigationDTO }` |
| DELETE | `/investigations/:id` | – | `204` (also deletes its Iocs, reports, assistant messages, unlinks TriagedMessage) |
| PUT (not PATCH) | `/investigations/:id/feedback` | `{ label: "confirmed_phishing"\|"false_positive"\|"legitimate"\|"needs_investigation", notes? (≤ 4 000 chars) }` | `200 { feedback: { label, notes, labeledAt } }` · `404` if not the owner (see `docs/phase5/interfaces.md`) |

`InvestigationSummary` = `{ id, incidentId, createdAt, source, subject, fromAddress, riskScore, riskLevel, feedbackLabel, iocCount, status }`.
`InvestigationDTO` = full schema 3.2 (minus `userId`) + `iocs: Ioc[]`. `htmlBody` is returned raw; the frontend must only render it through DOMPurify inside `<iframe sandbox="" srcDoc>`.

### 4.3 IOCs (Module G)
| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/iocs` | query `page, limit, type?, reputationStatus?, q?, investigationId?` | `200 { items: [Ioc], page, limit, total }` |
| GET | `/iocs/export` | query `format=json\|csv` (default `csv`), `defanged=true\|false` (default `true`), same filters | file download `phantomx-iocs-YYYYMMDD.<format>`, max 5 000 rows; header `X-PhantomX-Export-Truncated: true\|false`. CSV cells starting with `= + - @` (and tab/CR) are prefixed with `'`. JSON body = `{ exportedAt, defanged, count, truncated, items: [Ioc] }`, items have no separate `defangedValue`; `value` and `evidence` are defanged when `defanged=true`, raw when `false` |

### 4.4 Threat intelligence (Module E)
| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/threat-intel` | query `page, limit, provider?, verdict?, indicatorType?, q?` | `200 { items: [TiRecord + { investigationIds }], … }` — only indicators belonging to this user |
| POST | `/threat-intel/lookup` | `{ indicator, indicatorType: "url"\|"domain"\|"ipv4"\|"sha256", providers?: [..] }` | `200 { results: [TiRecord] }`; private IPs rejected `400`; URLs sanitized first |
| GET | `/threat-intel/status` | – | `200 { providers: [{ provider, configured: bool, recentRateLimited: bool }], budgets: { virusTotalPerInvestigation: 4, urlhausPerInvestigation: 5, abuseIpdbPerInvestigation: 3 }, cacheTtlHours: 6 }` |

`TiRecord` (API shape) = `{ provider, indicator, indicatorType, status, verdict, stats, checkedAt }`.

**`cached` is never returned by the API** (Phase 4 security review): not by `POST /threat-intel/lookup`, not in `GET /threat-intel` list items, not in the investigation DTO's `threatIntel[]`, and not in reports (JSON or PDF). The TI cache is global across users, so `cached` (or the cache entry's original `checkedAt`) would reveal that another user looked up the same indicator within the last 6 h. Internally the TI service and the stored `Investigation.threatIntel[]` still carry `cached`; controllers strip it. In the lookup response, `checkedAt` is the time of the answer; provider data may be up to `cacheTtlHours` old (see `/threat-intel/status`).

**Daily provider budgets** (shared by the whole deployment, one counter per provider per UTC day in the `RateLimitHit` collection; only real provider requests count, cache hits are free):

| Env var | Default | Scope |
|---|---|---|
| `TI_DAILY_BUDGET_VIRUSTOTAL` | `400` | all users (VT free tier: 500/day) |
| `TI_DAILY_BUDGET_ABUSEIPDB` | `900` | all users (AbuseIPDB free tier: 1 000/day) |
| `TI_DAILY_BUDGET_URLHAUS` | `5000` | all users |
| `TI_USER_DAILY_PROVIDER_CALLS` | `100` | per user, manual `POST /threat-intel/lookup` only |

When a budget is exhausted the record gets `status: "rate_limited"` with `stats.reason: "daily_budget"` (deployment budget) or `"user_daily_budget"` (per-user budget), never `clean`, and the investigation becomes `partial`. `0` means no requests to that provider. If MongoDB errors while connected, the budget check fails closed (denied).

### 4.5 AI SOC Assistant (Module I)
| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/assistant/:investigationId/messages` | – | `200 { messages: [{ id, role, content, createdAt, status }] }` |
| POST | `/assistant/:investigationId/messages` | `{ message (1–2 000 chars) }` | `201 { userMessage, assistantMessage }`; Gemini down → assistantMessage `{ status: "unavailable", content: "AI assistant unavailable: <reason>" }` |
| DELETE | `/assistant/:investigationId/messages` | – | `204` (clear history) |

### 4.6 Reports (Module J)
| Method | Path | Request | Response |
|---|---|---|---|
| POST | `/reports` | `{ investigationId }` | `201 { report: IncidentReport }` (regenerates if exists) |
| GET | `/reports` | query `page, limit` | `200 { items: [{ id, incidentId, investigationId, generatedAt, riskLevel }], … }` |
| GET | `/reports/:id` | – | `200 { report }` |
| GET | `/reports/:id/pdf` | – | `application/pdf` attachment `PHX-…pdf` (pdfkit) |
| GET | `/reports/:id/json` | – | `application/json` attachment |

`IncidentReport` (API shape) = `{ id, investigationId, incidentId, riskLevel, generatedAt, report, createdAt, updatedAt }` (schema 3.5 plus a top-level `riskLevel` copy, minus `userId`). The `report` body (also the `/json` download) additionally carries `aiSummary`: `null` unless the AI analysis completed, otherwise `{ label: "AI-generated (Gemini). Hypothesis, not verified evidence.", summary, recommendedInvestigationSteps, recommendedContainmentActions, evidenceVsHypothesisNotes }` (all text defanged).

### 4.7 Metrics & settings (Modules K, F, Settings page)
| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/metrics/dashboard` | query `days? = 30` (1–365) | `200 { days, totals: { analyzed, confirmedPhishing, legitimate, falsePositives, falseNegatives, needsInvestigation }, precision, detectionRate, averageRiskScore, riskDistribution: [{ riskLevel, count }], dailyCounts: [{ date, count }], recentInvestigations: [InvestigationSummary×5], recentIocs: [Ioc×8, without value] }` — precision/detectionRate are `null` when their denominator is 0. `recentIocs` items deliberately omit the raw `value` and carry defanged `evidence`; the frontend must display `defangedValue` |
| GET | `/settings/integrations` | – | `200 { integrations: [{ key: "gemini"\|"virustotal"\|"urlhaus"\|"abuseipdb"\|"gmailOAuth"\|"mailboxEncryption", configured: bool, detail }] }` — booleans only, never key values |
| GET | `/settings/scoring` | – | `200 { defaults, overrides, effective }` |
| PUT | `/settings/scoring` | `{ categoryCaps?, ruleWeights?, bands?, aiModifierEnabled? }` (bounded ranges) | `200 { effective }` |
| PUT | `/settings/preferences` | `{ externalLookupDefault }` | `200 { settings }` |

Metric definitions (as implemented in `backend/src/services/metrics/computeMetrics.js`): `totals`, rates, `averageRiskScore`, `riskDistribution` and `dailyCounts` cover the caller's investigations with status `completed` or `partial` created since midnight UTC `days − 1` days ago; `recentInvestigations`/`recentIocs` are the caller's latest items regardless of the window. falsePositives = every investigation labelled `false_positive`, **at any risk level** (the code does not check the risk level); falseNegatives = riskLevel Low/Moderate and label `confirmed_phishing`; precision = High/Critical labelled `confirmed_phishing` ÷ High/Critical labelled with a verdict (`confirmed_phishing`, `false_positive` or `legitimate`); `needs_investigation` and unlabelled investigations are **excluded from the denominator**; detectionRate = `confirmed_phishing` scored High/Critical ÷ all `confirmed_phishing`. Rates are rounded to 4 decimals, `averageRiskScore` to 1. No ML retraining is claimed.

### 4.8 Mailbox (Module L)
| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/mailbox/status` | – | `200 { configured: { gmail: bool, imap: bool }, connection: null \| { provider, emailAddress, status, lastSyncedAt } }` |
| GET | `/mailbox/gmail/auth-url` | – | `200 { url }` (scope `gmail.readonly` only, `access_type=offline`, `prompt=consent`, random `state` stored hashed in OAuthState) · `503 UNCONFIGURED` if Google keys / encryption key missing |
| GET | `/mailbox/gmail/callback` | query `code, state` (no Bearer; user identified via state) | `302` → `${FRONTEND_URL}/mailbox?connected=gmail` or `?error=<code>` |
| POST | `/mailbox/imap/connect` | `{ host, port (993 default), username, appPassword }` | `200 { connection }` after a test login; port **993 only** (TLS), host must resolve to a **public** IP (SSRF guard: private/loopback/link-local ranges rejected); app password encrypted, never returned |
| DELETE | `/mailbox` | – | `204` (revokes Google token when Gmail, deletes encrypted credentials + triage rows) |
| POST | `/mailbox/sync` | `{ folder: "INBOX"\|"SPAM", limit: 1–50 (default 20) }` | `200 { synced, items: [TriagedMessage] }` · `409 { error.code: "RECONNECT_REQUIRED" }` on `invalid_grant` — **zero TI / Gemini calls** |
| GET | `/mailbox/messages` | query `folder?, page, limit` | `200 { items: [TriagedMessage] sorted by localRiskScore desc, … }` |
| POST | `/mailbox/messages/:externalId/investigate` | `{ folder, externalLookupConsent: boolean }` | `201 { investigation: InvestigationDTO }` (links TriagedMessage) |

### 4.9 Rate limits (per IP + per user where authenticated, 15-min window)
auth 10 · investigations/preview 30 · investigations create 20 · threat-intel lookup 20 · assistant messages 30 · mailbox sync 10 · everything else 300.

---

## 5. Environment variables

**backend/.env.example**
```
NODE_ENV=development
PORT=5000
MONGODB_URI=            # required
JWT_SECRET=             # required, ≥32 chars
JWT_EXPIRES_IN=2h
CORS_ORIGIN=http://localhost:5173
FRONTEND_URL=http://localhost:5173
GEMINI_API_KEY=
GEMINI_MODEL=gemini-3.8-flash   # overridable; gemini-2.5-flash was shut down 2026-12-01
VT_API_KEY=
URLHAUS_API_KEY=
ABUSEIPDB_API_KEY=
TI_DAILY_BUDGET_VIRUSTOTAL=400     # deployment-wide, per UTC day (see §4.4)
TI_DAILY_BUDGET_ABUSEIPDB=900
TI_DAILY_BUDGET_URLHAUS=5000
TI_USER_DAILY_PROVIDER_CALLS=100   # per user, manual lookups only
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://localhost:5000/api/mailbox/gmail/callback
MAILBOX_ENCRYPTION_KEY= # 64 hex chars (32 bytes)
MAX_EML_BYTES=5242880  # set 4194304 on Vercel
```
**frontend/.env.example**: `VITE_API_URL=/api` (Vite dev server proxies `/api` to `http://localhost:5000`; Vercel serves `/api` on the same origin).
In Vercel, all backend variables are set in the project's Environment Variables (never committed).

---

## 6. Scoring model & threat model
- Rule catalogue, weight table, category caps, bands and worked examples → **`scoring-and-rules.md`**.
- Threats, mitigations, Vercel-specific risks and residual risks → **`threat-model.md`**.

---

## 7. Team plan for Phases 2–9 (proposed)

| Phase | Work | Owner(s) |
|---|---|---|
| 2 Scaffolding & health | repo layout, ESM, Vitest, Tailwind v4, env.js, asyncHandler, db, `/health`, auth endpoints, vercel.json skeleton | **Rex** |
| 3 Forensics core | parser (A), auth/header forensics (C), rule engine (B), IOC extractor (G) + unit tests | **Fade** (A, C, B), **Timmy** (G + fixtures) |
| 4 TI, Gemini, scoring | VT/URLhaus/AbuseIPDB + cache + budgets + URL sanitizer (E) | **Timmy** |
|  | Gemini service + MITRE mapper (D, H) | **Ghost** |
|  | Scoring engine (F) + pipeline orchestrator | **Fade** |
| 5 SOC workflows | Assistant (I), reports + PDF (J), feedback/metrics (K), settings endpoints + integration tests | **Mark** |
| 6 Frontend pages 1–10 | layout, auth, dashboard, analysis, results, history | **Rex** |
|  | Threat Intel, IOC Explorer, Assistant, Reports, Settings pages + component tests | **Gemini** |
| 7 Mailbox (L) | crypto, Gmail + IMAP connectors, triage routes | **Alan** |
|  | Page 11 Mailbox Scanner | **Gemini** |
| 8 Verification & bug bash | full test runs, synthetic samples, security review (IDOR, injection, XSS) | **Alan** (security) + **Mark** (QA) |
| 9 Deploy & README | Vercel + Atlas config, env vars, README with diagram + API docs | **Rex** |

Coordination rules: one shared repo folder `C:\Users\danis\OpenBot\Shared\PhantomX` (repo root), each owner edits only their own folders, shared contracts change only through Rex. Nothing is pushed to GitHub or deployed until Danish approves.

### What Danish will need to provide later (not now)
| When | Item |
|---|---|
| Phase 2 | MongoDB Atlas free cluster connection string (saved in the OpenBot key vault, never in chat) |
| Phase 4 | Gemini, VirusTotal, URLhaus, AbuseIPDB keys (vault) |
| Phase 7 | Google OAuth Client ID/Secret (vault) + Gmail test user |
| Phase 9 | Approval to create GitHub repo + Vercel project; then add the Vercel callback URL in Google Cloud |
