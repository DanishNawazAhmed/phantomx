# PhantomX

**AI-assisted phishing detection, email forensics and threat-intelligence platform** for Tier 1/Tier 2 SOC analysts.
Upload or paste a suspicious email, or pull it read-only from a mailbox, and PhantomX parses it safely, checks SPF/DKIM/DMARC, runs 27 deterministic detection rules, extracts and defangs IOCs, maps findings to MITRE ATT&CK and produces a 0–100 risk score with an incident report. Deterministic evidence drives the verdict. Threat-intel lookups and Google Gemini only add context; Gemini can never override the deterministic score.

**Live demo:** https://phantomx-neon.vercel.app

> **Status: Phase 9 of 9: deployed.** The app runs on Vercel with a MongoDB Atlas database.
>
> The public demo runs **without AI and threat-intel keys**: Gemini analysis, the AI assistant and VirusTotal/URLhaus/AbuseIPDB show "not configured", and Gmail connect is unavailable. IMAP connect and the full deterministic analysis (forensics, 27 rules, IOCs, MITRE, scoring, reports) work.

> [!WARNING]
> **Use synthetic test emails only.** Don't upload real or sensitive mail to the demo or to any deployment you don't control.

## Features

**Email analysis**
- `.eml` upload (4 MB on Vercel, 5 MB locally) or pasted raw email; preview first, nothing saved and no external calls
- Safe HTML preview: DOMPurify inside a fully sandboxed iframe; hidden text-direction (bidi) characters stripped from displayed fields
- Header forensics: SPF, DKIM, DMARC, Received chain, Reply-To / Return-Path mismatches

**Detection and scoring**
- 27 deterministic rules (impersonation, header mismatches, URLs, attachments, social engineering), including look-alike domains, Unicode homographs and disguised file names; authentication results add their own score
- IOC extraction (URL, domain, IPv4, email, file name, SHA-256), defanged by default; private and reserved IPs excluded
- MITRE ATT&CK mapping with an allowlist
- Explainable 0–100 score with category caps and risk bands (Low, Moderate, High, Critical); per-user rule weights in Settings

**Optional enrichment (consent-gated, per investigation)**
- Threat intel: VirusTotal v3, URLhaus v1, AbuseIPDB v2, with caching and daily budgets
- Gemini analysis: summary, indicators, recommended steps; it may adjust the score by at most ±10
- AI SOC assistant: chat about one investigation

**Workflow**
- Dashboard with counts and trends; history with filters and search
- Analyst feedback labels and notes
- IOC explorer with CSV/JSON export
- Incident reports as PDF or JSON
- Mailbox Scanner: read-only Gmail (OAuth with PKCE) or IMAP over TLS; local-only triage first, then Deep Investigate on chosen messages
- Responsive layout down to 360 px phones

## Architecture

```mermaid
flowchart LR
  B["Browser<br/>React SPA"]
  subgraph V["Vercel (one project, same origin)"]
    S["Static SPA<br/>frontend/dist"]
    F["/api/* serverless function<br/>Express app (api/index.js)"]
  end
  DB[("MongoDB Atlas")]
  TI["VirusTotal · URLhaus · AbuseIPDB"]
  G["Google Gemini API"]
  M["Gmail API (read-only) · IMAP over TLS"]
  B -->|HTTPS| S
  B -->|"HTTPS, Bearer JWT"| F
  F <--> DB
  F -.->|"only with consent, sanitised indicators"| TI
  F -.->|"only with consent, redacted + delimited"| G
  F -.->|"only after the user connects a mailbox"| M
```

Dotted arrows are optional outbound calls. Each one only happens when its key is configured and the user allowed it.

**Analysis pipeline** (`backend/src/services/pipeline/runInvestigation.js`):

```
parse email → header forensics (SPF/DKIM/DMARC) → detection rules → IOC extraction
  → threat intel (consent only) → MITRE mapping → deterministic score
  → Gemini analysis (consent only, modifier clamped to ±10) → final score → save
```

The investigation is saved as `processing` first and then finished as `completed`, `partial` or `failed`, so a deterministic result is never lost. An investigation still `processing` after a few minutes is marked failed (`timeout`).

Mailbox triage has two stages. **Sync** fetches up to 50 messages and runs only the local checks: zero threat-intel and zero Gemini calls. **Deep Investigate** runs the full pipeline on the one message the analyst picks.

Design and API contracts: [`docs/phase1/architecture-and-contracts.md`](docs/phase1/architecture-and-contracts.md). Full handoff: [`docs/HANDOFF.md`](docs/HANDOFF.md).

## Stack

- **Frontend:** React 18, Vite 8, Tailwind CSS v4, React Router 6, Recharts, lucide-react, DOMPurify
- **Backend:** Node.js 22+ (ES modules), Express 4, Zod 4, Mongoose 9 (MongoDB Atlas), JWT (HS256) + bcrypt, helmet, express-rate-limit, multer (memory only), mailparser, pdfkit
- **Integrations:** `@google/genai` (Gemini), VirusTotal v3, URLhaus v1, AbuseIPDB v2, `googleapis` (Gmail read-only), `imapflow` (IMAP)
- **Tests:** Vitest, Supertest, Testing Library, jsdom, mongodb-memory-server
- **Deploy:** Vercel (static frontend + Express as one serverless function under `/api`) + MongoDB Atlas

## Run locally

Needs Node.js 22 or newer.

```bash
# backend (port 5000)
cd backend
npm install
cp .env.example .env          # set MONGODB_URI and JWT_SECRET (see below)
npm run dev                   # or: npm run dev:memory  (throwaway in-memory MongoDB, no Atlas needed)

# frontend (port 5173, proxies /api to :5000)
cd frontend
npm install
cp .env.example .env
npm run dev
```

Then open http://localhost:5173. The optional keys (Gemini, threat intel, Gmail) can stay empty; their features show "not configured".

## Tests

```bash
npm test                      # both suites, from the repo root
npm test --prefix backend     # 69 files: 1176 passed, 1 skipped
npm test --prefix frontend    # 17 files: 116 passed
npm run build                 # production frontend build
```

All provider calls (VirusTotal, URLhaus, AbuseIPDB, Gemini, Gmail, IMAP) are mocked in the tests.

## Deploy your own

1. **Import** the repository on [Vercel](https://vercel.com/new). `vercel.json` already sets the install and build commands, the `/api` function (60 s max) and the security headers.
2. **Database:** add the **MongoDB Atlas** integration from the Vercel Marketplace (it creates a free cluster and sets `MONGODB_URI`), or paste your own Atlas connection string.
3. **Generate the secrets** on your machine. Use a new pair for production:
   ```bash
   # JWT_SECRET
   node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"
   # MAILBOX_ENCRYPTION_KEY (exactly 64 hex characters)
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
   Startup rejects a short, placeholder or guessable `JWT_SECRET`, so always use the command.
4. **Environment variables** (Settings → Environment Variables; mark the secrets as Sensitive):

   | Variable | Required | Value |
   |---|---|---|
   | `MONGODB_URI` | yes | set by the Atlas integration, or your own URI |
   | `JWT_SECRET` | yes | generated above |
   | `MAILBOX_ENCRYPTION_KEY` | for Gmail/IMAP | generated above |
   | `CORS_ORIGIN`, `FRONTEND_URL` | yes | your live URL, e.g. `https://<your-project>.vercel.app` (no trailing slash) |
   | `MAX_EML_BYTES` | yes | `4194304` (Vercel's request body limit is 4.5 MB) |
   | `GEMINI_API_KEY`, `GEMINI_MODEL` | optional | Gemini key; model defaults to `gemini-3.8-flash` |
   | `VT_API_KEY`, `URLHAUS_API_KEY`, `ABUSEIPDB_API_KEY` | optional | threat-intel keys |
   | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | optional | Gmail OAuth (next section) |
   | `TI_DAILY_BUDGET_*`, `TI_USER_DAILY_PROVIDER_CALLS` | optional | daily threat-intel caps; defaults 400 / 900 / 5000 / 100 |

   Leave `PORT`, `TRUST_PROXY`, `RATE_LIMIT_STORE` and `PROCESSING_STALE_MINUTES` unset on Vercel; the defaults are right. Never set `DEBUG_ERRORS` in production (it is ignored there anyway).
5. **Node.js version:** Settings → Build and Deployment → **22.x** or newer.
6. **Redeploy** after every environment-variable change; changes only apply to new deployments.
7. **Check:** `https://<your-project>.vercel.app/api/health` should return `{"status":"ok","db":"up",…}`.

Step-by-step key sign-ups and free-tier limits: [`docs/setup/api-keys.md`](docs/setup/api-keys.md).

## Gmail read-only setup (Google Testing mode)

1. In Google Cloud Console, create a project and enable the **Gmail API**.
2. Configure the OAuth consent screen as **External**, publishing status **Testing**, and add your own Google account as a test user.
3. Add the single scope `https://www.googleapis.com/auth/gmail.readonly`.
4. Create an OAuth client of type **Web application** with this authorised redirect URI:
   - production demo: `https://phantomx-neon.vercel.app/api/mailbox/gmail/callback`
   - your own deployment: `https://<your-project>.vercel.app/api/mailbox/gmail/callback`
   - local: `http://localhost:5000/api/mailbox/gmail/callback`
5. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` (the same URI) and `MAILBOX_ENCRYPTION_KEY`, then redeploy.

In Testing mode Google expires refresh tokens after **7 days** and allows at most 100 test users. PhantomX then shows "reconnect required". Publishing the app needs Google verification and, because `gmail.readonly` is a restricted scope, a security assessment.

Details: [`docs/phase7/interfaces.md`](docs/phase7/interfaces.md) and [`docs/setup/api-keys.md`](docs/setup/api-keys.md).

## API overview

All paths start with `/api`. JSON errors use `{ "error": { "code", "message" } }`. Every route except health, register, login and the Gmail callback needs `Authorization: Bearer <jwt>`. Another user's data always returns 404.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | API and database status (no auth) |
| POST | `/auth/register` | Create an account → JWT (no auth) |
| POST | `/auth/login` | Log in → JWT (no auth; failed attempts throttled per account) |
| GET | `/auth/me` | Current user and settings |
| POST | `/investigations/preview` | Parse an upload or paste; nothing saved, no external calls |
| POST | `/investigations` | Full analysis; `externalLookupConsent` gates threat intel and Gemini |
| GET | `/investigations` | List with paging, filters, search and sort |
| GET | `/investigations/:id` | One investigation with its IOCs |
| DELETE | `/investigations/:id` | Delete it with its IOCs, reports and chat |
| PUT | `/investigations/:id/feedback` | Analyst label and notes |
| GET | `/iocs` | IOCs across your investigations |
| GET | `/iocs/export` | CSV or JSON export, defanged by default, max 5000 rows |
| GET | `/threat-intel` | Your cached threat-intel results |
| POST | `/threat-intel/lookup` | Manual lookup of one indicator |
| GET | `/threat-intel/status` | Provider configuration and budget status |
| GET | `/metrics/dashboard` | Dashboard counts and trends |
| GET | `/settings/integrations` | Which integrations are configured (true/false only) |
| GET | `/settings/scoring` | Your rule weights, category caps and risk bands |
| PUT | `/settings/scoring` | Change them |
| PUT | `/settings/preferences` | User preferences |
| GET | `/assistant/:investigationId/messages` | AI assistant chat history for one investigation |
| POST | `/assistant/:investigationId/messages` | Ask the assistant (Gemini only with that investigation's consent) |
| DELETE | `/assistant/:investigationId/messages` | Clear the chat |
| POST | `/reports` | Generate or regenerate an incident report |
| GET | `/reports` | List reports |
| GET | `/reports/:id` | One report |
| GET | `/reports/:id/pdf` | PDF download |
| GET | `/reports/:id/json` | JSON download (IOCs defanged) |
| GET | `/mailbox/status` | Connected mailbox, if any |
| GET | `/mailbox/gmail/auth-url` | Start the Gmail OAuth flow |
| GET | `/mailbox/gmail/callback` | Google redirect target (no auth; state-checked) |
| POST | `/mailbox/gmail/pending` | Show which Gmail account is waiting to be connected |
| POST | `/mailbox/gmail/confirm` | Confirm and store the Gmail connection |
| POST | `/mailbox/gmail/discard` | Discard a pending Gmail grant |
| POST | `/mailbox/imap/connect` | Connect IMAP (port 993, TLS, public hosts only) with an app password |
| POST | `/mailbox/sync` | Fetch and triage messages locally (no external lookups) |
| GET | `/mailbox/messages` | Triaged messages, highest local risk first |
| POST | `/mailbox/messages/:externalId/investigate` | Deep Investigate one message |
| DELETE | `/mailbox` | Disconnect: revoke and delete stored credentials and triage data |

Full request and response contracts: [`docs/phase1/architecture-and-contracts.md`](docs/phase1/architecture-and-contracts.md) §4.

## Security highlights

- **Consent before data leaves:** one per-investigation flag gates threat intel, Gemini and the assistant. Recipients and URL secrets are redacted, and only fixed provider hosts are called.
- **Prompt-injection defences:** email text is delimited as untrusted, Gemini output is schema-checked, invented IOCs are removed, MITRE IDs are allowlisted and the score modifier is clamped.
- **Safe rendering:** HTML only through DOMPurify in a sandboxed iframe, bidi characters stripped, homograph detection, and CSV formula-injection neutralisation (including full-width, small-form and hidden-prefix variants).
- **API hardening:**
  - strict Zod validation on every body, query and parameter
  - owner scoping with 404s
  - rate limits stored in MongoDB, plus a per-account failed-login throttle
  - `Cache-Control: no-store`, helmet and strict CSP/HSTS headers
  - generic 500s with no stack traces in production
- **Secrets:** weak `JWT_SECRET` refused at startup. Mailbox credentials are encrypted with AES-256-GCM. Tokens and passwords are never returned or logged.
- **SSRF guards:** threat-intel lookups refuse private, reserved and non-canonical addresses, and IMAP hosts must resolve to a public IP.

Threat model: [`docs/phase1/threat-model.md`](docs/phase1/threat-model.md). Phase 8 bug bash: [`docs/phase8/security-findings.md`](docs/phase8/security-findings.md).

## Known limitations

- **No live provider tests yet:** VirusTotal, URLhaus, AbuseIPDB, Gemini and Gmail are covered by mocked tests only; the public demo has no keys for them.
- **Atlas free tier:** limited storage and shared resources; there is no per-user storage quota.
- **Vercel Hobby:** each API request must finish within 60 s, and requests run on serverless instances (no background jobs or cron).
- **Upload size:** 4 MB per `.eml` on Vercel (request bodies are capped at 4.5 MB); 5 MB locally.
- **Forgeable authentication results:** SPF/DKIM/DMARC verdicts are read from the email's own headers and labelled "Header-Observed (Unverified Independently)". DKIM signatures are not re-verified cryptographically, so a forged header can mislead them.
- **No JWT revocation:** tokens stay valid until their 2 h expiry; there is no server-side logout or password reset.
- **Gemini free tier:** Google may use submitted content to improve its products, and human reviewers may read it. Analyse synthetic emails only.
- **Gmail in Testing mode:** reconnect every 7 days, at most 100 test users.
- **Shared free quotas:** threat-intel free tiers are shared by all users of a deployment (daily budgets keep it inside them).
- **Prompt injection** can't be fully prevented; its impact is bounded (score modifier ±10, IOC and MITRE checks).
- **No attachment sandboxing:** attachments are hashed and inspected by name and type only, never opened or run (by design).
- **Accepted low risks:** the register endpoint reveals whether an email is already registered; React Router 6 advisories don't apply (no SSR, no user-controlled navigation); not yet tested on a physical phone.

## Project docs

- [`docs/SPEC.md`](docs/SPEC.md): full specification
- Phase 1 design: [`architecture-and-contracts.md`](docs/phase1/architecture-and-contracts.md), [`scoring-and-rules.md`](docs/phase1/scoring-and-rules.md), [`threat-model.md`](docs/phase1/threat-model.md)
- Phase 3 (email, forensics, rules, IOCs): [`docs/phase3/interfaces.md`](docs/phase3/interfaces.md)
- Phase 4 (threat intel, Gemini, MITRE, scoring): [`docs/phase4/interfaces.md`](docs/phase4/interfaces.md), [`provider-api-notes.md`](docs/phase4/provider-api-notes.md)
- Phase 5 (assistant, reports, metrics, settings): [`docs/phase5/interfaces.md`](docs/phase5/interfaces.md)
- Phase 6 (frontend): [`docs/phase6/interfaces.md`](docs/phase6/interfaces.md)
- Phase 7 (mailbox): [`docs/phase7/interfaces.md`](docs/phase7/interfaces.md)
- Phase 8 (hardening and QA): [`plan.md`](docs/phase8/plan.md), [`qa-report.md`](docs/phase8/qa-report.md), [`security-findings.md`](docs/phase8/security-findings.md)
- Setup: [`docs/setup/api-keys.md`](docs/setup/api-keys.md)
- Handoff of record: [`docs/HANDOFF.md`](docs/HANDOFF.md)

## Credits

Built as a portfolio project. All sample emails, indicators and test data are simulated.
