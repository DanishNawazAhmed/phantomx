# MASTER DEVELOPMENT SPECIFICATION: PHANTOMX
**AI-Powered Phishing Detection, Email Forensics & Threat Intelligence Platform**

Act as a senior cybersecurity engineer, SOC analyst, full-stack developer, AI engineer, and software architect. Design and build **PHANTOMX**, a production-minded, evidence-driven phishing investigation and threat intelligence platform built to demonstrate Tier 1/Tier 2 SOC Analyst capabilities.

PHANTOMX must NOT be a generic AI wrapper or toy classifier. Deterministic forensics, email authentication analysis, and real external threat intelligence form the core detection pipeline; Google Gemini correlates, explains, and contextualizes evidence without ever overriding deterministic risk scoring or fabricating indicators.

---

## 1. LOCKED TECHNOLOGY STACK & RUNTIME CONVENTIONS
Enforce these exact conventions to prevent version conflicts, import mismatches, runtime crashes, and test-runner failures:

- **Runtime & Module System:** Node.js >=22 (LTS; `@google/genai` 3.x requires Node 22+), **ES Modules (`"type": "module"`)** in both `backend/` and `frontend/`. Never mix `require()` and `import`.
- **Frontend:** React 18+, Vite, `lucide-react`, `recharts`, `dompurify`, `react-router-dom@^6.28.0` (pinned for stable routing syntax).
- **Tailwind CSS Pin:** Use Tailwind CSS v4 with `@tailwindcss/vite` (`@import "tailwindcss";` in CSS) OR pin `tailwindcss@^3.4.17` with `postcss` and `autoprefixer`—do not mix v3 config commands (`npx tailwindcss init -p`) with v4 packages.
- **Backend:** Node.js, Express `^4.21.0`, JavaScript (ESM), `zod` (strict request/env validation), `multer` (memory storage only), `mailparser`, `googleapis` (Gmail API OAuth 2.0 read-only), `imapflow` (ESM-native IMAP fallback; never legacy `node-imap`), `helmet`, `cors`, `express-rate-limit`, `bcryptjs`, `jsonwebtoken`, `pdfkit` (backend PDF report generation).
- **Express 4 Async Rule:** Wrap every `async` Express controller in a shared `utils/asyncHandler.js` utility so rejected promises always reach centralized error middleware and never crash the Node process.
- **Database:** MongoDB + Mongoose (with `mongoose.set('sanitizeFilter', true)` enabled globally). Do NOT install deprecated `express-mongo-sanitize`.
- **AI SDK:** Official `@google/genai` SDK ONLY (never legacy `@google/generative-ai`). Initialize via `new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY })`, call `ai.models.generateContent(...)` with `config: { responseMimeType: "application/json", responseSchema: ... }`, and load the model name from `process.env.GEMINI_MODEL` (default: `gemini-3.8-flash`). The model is overridable via the `GEMINI_MODEL` env var (`gemini-2.5-flash` was shut down by Google on 2026-12-01; see `docs/phase4/provider-api-notes.md`).
- **Gemini SDK Syntax Rule:** In `@google/genai`, read output via the `response.text` property (NEVER `response.text()`). Always parse with `try/catch` and validate with Zod.
- **Threat Intelligence APIs:** VirusTotal API v3, URLhaus API v1, AbuseIPDB API v2 using native Node 22+ `fetch` with `AbortSignal.timeout()`. Cap automatic VirusTotal API calls to **4 total per investigation** (prioritizing attachment SHA-256 hashes, then flagged URLs, then sender domain) so requests never exceed free-tier limits or HTTP timeouts.
- **Testing:** **Vitest** for both backend and frontend, plus `supertest` (backend API integration) and `@testing-library/react` (frontend components).
- **Naming Contract:** Use `camelCase` consistently across all JSON API payloads, Mongoose schemas, and React components.

Do not invent package names, SDK methods, API endpoints, or MITRE ATT&CK IDs.

---

## 2. CORE MODULES & TECHNICAL GUARDRAILS

### MODULE A: EMAIL INGESTION & SAFE PREVIEW
- Support `.eml` file upload (via `multer.memoryStorage()`, max 5 MB, validate `.eml` extension + MIME/header structure, reject binaries/empty payloads, never write uploaded files or attachments to disk), raw pasted email content (headers + body or body-only), and raw RFC 2822 buffers ingested from Module L.
- Parse with `mailparser` (`simpleParser`) to extract: Subject, From (display name + address), To, Reply-To, Return-Path, Date, Message-ID, full headers (including all `Received` hops and `Authentication-Results`), plain-text body, HTML body, URLs (including anchor `href` vs visible anchor text mismatches), and attachment metadata (filename, MIME type, size, and in-memory SHA-256 hash).
- Handle malformed MIME/headers gracefully without crashing.
- **XSS & Tracking Pixel Protection (Mandatory):** Never render raw email HTML with unguarded `dangerouslySetInnerHTML`. Default preview to plain text. Provide an optional "Safe HTML Preview" sanitized with `DOMPurify` (stripping `<script>`, event handlers, `<form>`, `<iframe>`, and rewriting/blocking external `http(s)` image `src` attributes to prevent tracking pixel beacons) rendered inside `<iframe sandbox="" srcDoc={sanitizedHtml} />`. Never auto-open links or auto-download/execute attachments.

### MODULE B: DETERMINISTIC RULE-BASED DETECTION ENGINE
Implement modular, unit-tested rules covering:
- Display-name impersonation & lookalike/typosquatted domains (e.g., Levenshtein distance against protected brand list, Punycode/IDN `xn--` homograph checks).
- `From` vs `Reply-To` and `From` vs `Return-Path` domain mismatches.
- Suspicious URLs: anchor text vs `href` domain mismatch, raw IPv4 URLs, known URL shorteners, excessive subdomains, suspicious TLDs, credential-lure paths (`/login`, `/verify`, `/reset`), `@` obfuscation.
- High-risk attachment types (`.exe`, `.js`, `.vbs`, `.iso`, `.lnk`, `.html`, `.zip`, double extensions like `.pdf.exe`, macro-enabled Office docs).
- Social engineering heuristics (urgency, credential harvesting, wire/invoice/financial fraud).
- **False-Positive Guardrail:** Every rule returns `{ ruleId, name, category, severity, weight, evidence, description }`. Keyword rules alone must carry low individual weight so legitimate security/billing notifications are not automatically flagged as phishing.

### MODULE C: EMAIL AUTHENTICATION & HEADER FORENSICS
- Parse `Authentication-Results`, `Received-SPF`, `DKIM-Signature`, `Received` hop chain, `From`, `Return-Path`, and `Reply-To`.
- Classify SPF, DKIM, and DMARC strictly as: `pass | fail | softfail | neutral | none | unknown`.
- Check domain alignment (`From` domain vs `Return-Path` / `DKIM d=` / `Reply-To`).
- **Evidence Integrity Rule:** Never claim an auth check passed without header evidence. Explicitly label header-derived results as `"Header-Observed (Unverified Independently)"` because raw `Authentication-Results` headers in uploaded `.eml` files can be spoofed prior to ingestion.

### MODULE D: GOOGLE GEMINI CONTEXTUAL ANALYSIS
- Feed Gemini structured evidence: sanitized email metadata, truncated/delimited body text, extracted URLs, rule findings, auth analysis, and threat intelligence summaries.
- Request structured JSON validated by Zod covering: `summary`, `phishingIndicators`, `socialEngineeringTechniques`, `impersonationAssessment`, `likelyObjective`, `becIndicators`, `mitreMappings`, `recommendedInvestigationSteps`, `recommendedContainmentActions`, and `evidenceVsHypothesisNotes`.
- **AI Security & Reliability Rules:**
  - Wrap untrusted email text inside explicit delimiters (e.g., `<UNTRUSTED_EMAIL_DATA>...</UNTRUSTED_EMAIL_DATA>`) and instruct the system prompt to treat all content inside as passive data, ignoring any embedded instructions (prompt injection defense).
  - Never allow Gemini to invoke external tools, modify risk scores, or invent IOCs not present in the input payload (verify any IOCs Gemini references against extracted IOCs).
  - Read `response.text` (property, not function), parse inside `try/catch`, and validate against the Zod schema.
  - Handle timeouts (15s cap), `429` rate limits, missing keys, and invalid JSON gracefully—the investigation must still complete using deterministic + TI results with `aiAnalysis.status = "unavailable"`.

### MODULE E: THREAT INTELLIGENCE ENGINE
Keep providers modular under `backend/src/services/threat-intelligence/` with a MongoDB TTL cache (6 hours) and strict per-investigation lookup budgets to protect free-tier quotas and prevent HTTP timeouts:
1. **VirusTotal API v3 (Max 4 automatic lookups per investigation):**
   - Priority order for automatic budget: (1) attachment SHA-256 hashes, (2) rule-flagged/suspicious URLs, (3) sender domain. Remaining IOCs can be checked on demand from the Threat Intelligence page.
   - Header: `x-apikey: <VT_API_KEY>`.
   - URL lookup: `GET https://www.virustotal.com/api/v3/urls/{base64url(url)}` (strip trailing `=` padding).
   - Domain lookup: `GET https://www.virustotal.com/api/v3/domains/{domain}`.
   - File hash lookup: `GET https://www.virustotal.com/api/v3/files/{sha256}`.
   - Handle `404` as `not_found`, `429` as `rate_limited`, and timeouts as `unavailable`—never interpret errors or timeouts as `"clean"`.
2. **URLhaus API v1 (Max 5 unique URLs per investigation):**
   - Endpoint: `POST https://urlhaus-api.abuse.ch/v1/url/` with `Auth-Key: <URLHAUS_API_KEY>` header and `application/x-www-form-urlencoded` body (`url=...`).
   - If `URLHAUS_API_KEY` is missing, gracefully return `{ status: "unconfigured" }` without crashing.
3. **AbuseIPDB API v2 (Max 3 unique public IPv4 addresses per investigation):**
   - Endpoint: `GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90` with headers `Key: <ABUSEIPDB_API_KEY>` and `Accept: application/json`.
   - **Strict IP Filtering:** Extract candidate IPv4 addresses from originating `Received` headers and body, and **strictly exclude** private/reserved ranges (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`) before querying external APIs.
- **URL Privacy Sanitization:** Before sending any extracted URL to VirusTotal or URLhaus, strip sensitive query parameters (`token`, `code`, `auth`, `key`, `session`, `reset`, `password`, `sig`)—or query domain-only when private auth/reset links are detected—so personal session tokens or password-reset links are never leaked to public threat-intel databases.

Every TI record must store `{ provider, indicator, indicatorType, status, verdict, stats, checkedAt, cached }`. Never fabricate TI responses.

### MODULE F: EXPLAINABLE BACKEND RISK SCORING ENGINE
- Compute a deterministic `0–100` score exclusively in the backend from configurable weights stored in a config module (and viewable/adjustable in Settings):
  - Rule-based detections (capped per category to avoid double-counting correlated signals)
  - Email authentication anomalies
  - Threat intelligence reputation hits (URL, domain, IP, attachment hash)
  - Optional bounded AI confidence modifier (strictly capped, e.g., max ±10 points, never sole driver)
- Configurable severity bands: `0–19 Low`, `20–39 Moderate`, `40–69 High`, `70–100 Critical`.
- Missing/unavailable TI or AI data contributes `0` (neither penalized as malicious nor rewarded as clean).
- Return `scoreBreakdown[]` detailing every contributing factor, points added, category cap applied, and plain-English justification.

### MODULE G: IOC EXTRACTION & EXPORT
- Extract, deduplicate, and support defanged display for: URLs, domains, public IPv4s, email addresses, attachment filenames, and SHA-256 hashes.
- Each IOC stores `{ value, defangedValue, type, sourceLocation, reputationStatus, confidence, evidence }`.
- Never mark private IPs or ordinary sender/recipient addresses as malicious by default.
- Provide copy-to-clipboard (original or defanged, e.g., `hxxp://`, `[.]`) and export as **JSON** and **CSV** (with CSV formula-injection neutralization for values starting with `=`, `+`, `-`, `@`, including full-width/small-form variants and the same characters after leading whitespace or invisible characters).

### MODULE H: EVIDENCE-BASED MITRE ATT&CK MAPPING
Map findings strictly using this verified Enterprise ATT&CK allowlist (do not invent IDs or map from isolated keywords):
- `T1566` — Phishing
- `T1566.001` — Spearphishing Attachment
- `T1566.002` — Spearphishing Link
- `T1566.003` — Spearphishing via Service
- `T1598` — Phishing for Information
- `T1204.001` — User Execution: Malicious Link
- `T1204.002` — User Execution: Malicious File
- `T1656` — Impersonation

Each mapping requires `{ techniqueId, name, tactic, confidence, supportingEvidence, explanation }`.

### MODULE I: AI SOC INVESTIGATION ASSISTANT
- Scoped strictly to a selected investigation ID owned by the authenticated user.
- Sends the investigation's persisted evidence (headers, rules, score breakdown, IOCs, TI results, MITRE mappings) as grounded context to Gemini.
- Refuses to invent evidence or claim actions were executed; clearly distinguishes recommendations from verified facts.
- Persists chat history per investigation in MongoDB.

### MODULE J: SOC INCIDENT REPORT GENERATOR
- Generates structured reports containing: Incident ID, timestamp, email metadata, classification, risk score + breakdown, authentication table, detection findings, extracted IOCs, TI summary, MITRE mappings, business impact assessment, containment/remediation steps, and explicit separation of **Confirmed Evidence**, **Suspected Activity**, and **Unavailable Data**.
- Exportable as **JSON** and server-generated **PDF** (`pdfkit`).

### MODULE K: ANALYST FEEDBACK & METRICS
- Analysts can label any investigation: `confirmed_phishing`, `false_positive`, `legitimate`, or `needs_investigation`, plus analyst notes.
- Dashboard/Metrics compute: total analyzed, confirmed phishing, legitimate, false positives, false negatives (where ground truth/reclassification exists), precision/detection rate, and average risk score.
- Do not claim automated ML retraining occurs from feedback.

### MODULE L: PERSONAL MAILBOX INTEGRATION (TWO-STAGE TRIAGE)
Allow authenticated analysts to connect a personal mailbox in strict read-only mode to scan recent emails without manually downloading `.eml` files:
- **Modular Connectors (`backend/src/services/mailbox/`):**
  1. **Gmail OAuth 2.0 (Primary):** Use official `googleapis` with strict read-only scope `https://www.googleapis.com/auth/gmail.readonly` (never request modify, delete, or send scopes). Fetch raw RFC 2822 emails via `gmail.users.messages.get({ userId: "me", id, format: "raw" })`, decode `Buffer.from(res.data.raw, "base64url")`, and feed directly into the existing `mailparser` pipeline (Module A).
  2. **IMAP Fallback (Universal):** Use `imapflow` with TLS (`secure: true`), user-provided host/port, and App Password. Fetch raw message source (`source: true`) and feed into `mailparser`.
- **Two-Stage Scanning Architecture (Mandatory):**
  - **Stage 1 — Local Triage (`POST /api/mailbox/sync`):** Fetch at most the latest 20 messages (configurable up to 50) from `INBOX` or `SPAM`. Run ONLY local deterministic parsing (Module A), authentication analysis (Module C), and rule-based pre-scoring (Module B). NEVER call VirusTotal, URLhaus, AbuseIPDB, or Gemini automatically during inbox sync.
  - **Stage 2 — Deep Investigation (`POST /api/mailbox/messages/:externalId/investigate`):** Only when the user clicks "Deep Investigate" on a specific triaged message, fetch/use the raw email and run the full pipeline (Modules D–H) after verifying the user's external-lookup consent flag, creating a full saved `Investigation`.
- **Token Security & Resilience:**
  - Encrypt all stored OAuth `accessToken` / `refreshToken` or IMAP App Passwords in MongoDB using Node's native `crypto` (`aes-256-gcm` with random 12-byte IV and auth tag) using a 32-byte hex `MAILBOX_ENCRYPTION_KEY` from `.env`. Never store plaintext tokens or return credentials in any API response.
  - Provide a one-click **Disconnect Mailbox** endpoint that deletes encrypted credentials from MongoDB (and revokes Google OAuth tokens when applicable).
  - Gracefully handle expired/revoked OAuth tokens (`invalid_grant`, common after 7 days in Google OAuth Testing Mode) by updating connection status to `reconnect_required` instead of throwing `500` errors.
  - If `GOOGLE_CLIENT_ID` / `MAILBOX_ENCRYPTION_KEY` are not configured, disable mailbox endpoints gracefully with a clear `unconfigured` status rather than crashing server startup.

---

## 3. FRONTEND DESIGN & PAGES
Build a clean, dark-themed enterprise SOC/SIEM interface (dark charcoal `#0B0F17` / `#111827`, crisp borders, muted red for critical/high, amber for moderate, blue for info, emerald for verified safe; zero garish neon glow or dead buttons):
1. **Login / Register** (JWT `Authorization: Bearer` auth, form validation, clear error states)
2. **Main Dashboard** (KPI cards, threat distribution chart via Recharts, recent investigations table, recent IOC discoveries)
3. **Email Analysis** (`.eml` drag-and-drop + raw paste toggle, pre-analysis safe metadata/preview panel, explicit external-TI lookup consent toggle so private emails aren't sent externally without user consent)
4. **Investigation Results** (visual risk gauge, score breakdown, tabs for Headers/Auth, Detections, Safe Preview, IOCs, Threat Intel, MITRE ATT&CK, AI Summary, Analyst Feedback)
5. **Threat Intelligence** (search/filter cached TI results across investigations + manual single-IOC on-demand lookup with rate-limit status)
6. **IOC Explorer** (searchable, filterable cross-investigation IOC table with defang toggle, JSON/CSV export)
7. **Investigation History** (paginated, filterable by risk level/feedback status, delete/re-open)
8. **AI SOC Assistant** (investigation selector + grounded Q&A chat with quick-prompt chips)
9. **Incident Reports** (preview generated reports + download PDF/JSON)
10. **Settings & System Health** (**Read-only** status indicators showing which server `.env` integrations—Gemini, VirusTotal, URLhaus, AbuseIPDB, Gmail OAuth, Mailbox Encryption—are configured; never accept, store, or display raw server API keys in the UI; plus configurable risk scoring weights & thresholds saved per user)
11. **Mailbox Scanner** (Connect Gmail OAuth / IMAP or Disconnect mailbox, Inbox vs Spam folder selector, Sync Inbox button, local triage queue sorted by local risk score showing Sender, Subject, Auth Badges, Local Risk Score, and a "Deep Investigate" button with clear privacy notice)

---

## 4. ARCHITECTURE, DATABASE & SECURITY
- **Modular Structure:** Separate `backend/src/{config,controllers,routes,middleware,models,services/{ai,email,detection,threat-intelligence,scoring,ioc,reports,mailbox},utils,validators}` and `frontend/src/{components,pages,layouts,hooks,services,context,utils}`.
- **MongoDB Schemas (owned by `userId` for strict access control):** `User`, `Investigation` (metadata, headers, authResults, detections, riskScore, scoreBreakdown, aiAnalysis, mitreMappings, feedback, status), `Ioc`, `ThreatIntelCache`, `IncidentReport`, `AssistantMessage`, `MailboxConnection` (provider, emailAddress, encryptedCredentials, status, lastSyncedAt), `TriagedMessage` (externalMessageId, folder, sender, subject, receivedAt, authSummary, localRiskScore, localDetections, linkedInvestigationId).
- **Security Controls:**
  - Strict ownership check (`{ _id, userId: req.user.id }`) on every read/write/delete route (prevents IDOR).
  - `helmet()`, locked `cors({ origin: process.env.CORS_ORIGIN })`, `express-rate-limit` (stricter limits on auth, analysis, mailbox sync, and AI chat endpoints).
  - Zod validation on every request body, param, and query; shared `utils/asyncHandler.js` wrapping every async controller; centralized error middleware that hides stack traces in production and never logs secrets or OAuth tokens.
  - Validate required environment variables at startup (`config/env.js`), failing fast if `MONGODB_URI` or `JWT_SECRET` is missing while gracefully degrading optional TI, Gemini, and Mailbox keys.
  - Frontend uses `import.meta.env.VITE_API_URL` (zero hardcoded `localhost` URLs).

---

## 5. TESTING, VERIFICATION & DEPLOYMENT
- Use **safe synthetic fixtures and mocked external HTTP/OAuth/IMAP responses** (never hit live malicious infrastructure or live user inboxes in automated tests).
- Write Vitest tests covering:
  - Email parser (valid `.eml`, malformed headers, empty input, HTML-only, multiple URLs, attachments, oversized file rejection)
  - Rule engine & scoring engine (phishing samples, legitimate marketing/security emails without false positives, double-counting prevention, missing TI neutrality)
  - Auth parser (pass/fail/softfail/none/unknown + spoofed header disclaimer)
  - Gemini service (valid structured JSON via `response.text`, malformed JSON recovery, timeout, `429`, missing key, prompt-injection payload inside email)
  - TI services (VT base64url encoding + 4-call cap, sensitive URL query-parameter stripping, URLhaus `Auth-Key` header, AbuseIPDB private IP blocking, cache hit, timeout/rate-limit handling)
  - Mailbox integration (AES-256-GCM encrypt/decrypt round-trip, mocked `googleapis` & `imapflow` raw email ingestion, `invalid_grant` reconnect state, and verification that `POST /api/mailbox/sync` makes zero external TI or Gemini calls)
  - Backend API security (401 unauthenticated, 403/404 cross-user IDOR attempt, invalid Zod payload, NoSQL injection attempt)
  - Frontend components (loading, error, empty states, form validation, sanitized HTML preview, Mailbox Scanner triage states)
- Provide `.env.example` (backend including `MAILBOX_ENCRYPTION_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`; plus frontend), deployment configs for **Vercel** (frontend), **Render** (backend), and **MongoDB Atlas**, and a comprehensive `README.md` with architecture diagram, API docs, setup, Gmail OAuth Testing Mode setup, test commands, and known limitations.
- Never claim tests or builds pass unless actually executed and verified.

---

## 6. PHASED EXECUTION WORKFLOW (STRICT PHASE GATES)
Do NOT generate the entire application in one response. Work strictly one phase at a time, and **wait for my approval** before moving to the next phase:

- **PHASE 1 — Architecture & Contracts:** Present system architecture diagram, folder tree, exact Mongoose schemas (including `MailboxConnection` & `TriagedMessage`), shared JSON API contracts (request/response shapes for every endpoint), scoring weight table, and threat model/security risks. **Stop and wait for approval.**
- **PHASE 2 — Project Scaffolding & Health Check:** Initialize `backend/` and `frontend/`, install dependencies, configure ESM + Vitest + Tailwind + Zod env validation + `utils/asyncHandler.js` + MongoDB connection + `/api/health` + Auth endpoints (`register`, `login`, `me`). Verify both servers start cleanly.
- **PHASE 3 — Forensics Core:** Implement email ingestion (`multer` memory + `mailparser`), authentication parser, rule-based detection engine, IOC extractor, and unit tests.
- **PHASE 4 — Threat Intel, Gemini & Scoring:** Implement VirusTotal (4-call cap + URL parameter sanitization), URLhaus, and AbuseIPDB services with caching, `@google/genai` service (`response.text` + Zod + prompt-injection defenses), MITRE mapper, and deterministic risk scoring engine + mocked tests.
- **PHASE 5 — SOC Workflows:** Implement AI SOC Assistant endpoints, PDF/JSON Incident Report generator, Analyst Feedback & dashboard metrics endpoints, and Settings/Health endpoints + integration tests.
- **PHASE 6 — Core Frontend SOC Platform:** Build Pages 1–10 connected to live backend APIs with loading/error/empty states, safe iframe email preview, Recharts visualizations, and component tests.
- **PHASE 7 — Personal Mailbox Integration (Module L):** Implement AES-256-GCM token crypto utility, Gmail OAuth 2.0 (`googleapis`) & IMAP (`imapflow`) read-only connectors, Two-Stage Triage routes (`/api/mailbox/sync` and `/api/mailbox/messages/:externalId/investigate`), Page 11 (Mailbox Scanner), and mocked Vitest tests.
- **PHASE 8 — End-to-End Verification & Bug Bash:** Run `npm run build`, backend Vitest suite, frontend Vitest suite, test synthetic phishing + legitimate + malformed `.eml` samples and mailbox triage flow, inspect console/server logs, and fix every reproducible issue.
- **PHASE 9 — Deployment & Portfolio README:** Finalize production configs (Vercel/Render/Atlas), `.env.example` files, and complete `README.md`.

**START NOW WITH PHASE 1 ONLY.** Present the architecture, schemas, API contracts, scoring model, and security threat model, then wait for my approval before writing application code.