# PhantomX

**AI-powered phishing detection, email forensics & threat intelligence platform** for Tier 1/Tier 2 SOC workflows.
Deterministic forensics, email-authentication analysis and real threat-intel lookups drive the verdict; Google Gemini only explains and correlates evidence and can never override the deterministic risk score.

> Status: **Phase 8 of 9 complete.** Done: the web app (login, dashboard, email analysis with safe preview, investigation results, history, threat intelligence, IOC explorer, AI assistant, incident reports, settings, Mailbox Scanner), read-only Gmail (OAuth with PKCE and a confirm step) and IMAP mailbox connection with encrypted credentials and local-only triage, on top of email parsing and safe preview, SPF/DKIM/DMARC header forensics, 27 deterministic detection rules, IOC extraction, saved investigations, threat intel (VirusTotal, URLhaus, AbuseIPDB, consent-gated), Gemini analysis (consent-gated), MITRE mapping, risk scoring, analyst feedback, IOC list/export, dashboard metrics, settings, the AI SOC assistant chat and PDF/JSON incident reports. Phase 8 added hardening (stale-job sweep, strict query checks, login throttling, strong-secret checks, hidden-character defences), a phone/tablet layout, end-to-end tests and a security bug bash. Still to come: deployment (Phase 9) and live tests with real API keys and Gmail.
> Full specification: [`docs/SPEC.md`](docs/SPEC.md) · Approved design: [`docs/phase1/`](docs/phase1/)

## Stack
- **Frontend:** React 18, Vite, Tailwind CSS v4, React Router 6, Recharts, lucide-react, DOMPurify
- **Backend:** Node.js 22+ (ESM), Express 4, Zod, Mongoose (MongoDB Atlas), JWT, helmet, express-rate-limit
- **AI / TI (later phases):** `@google/genai`, VirusTotal v3, URLhaus v1, AbuseIPDB v2, Gmail API (read-only)
- **Tests:** Vitest, Supertest, Testing Library, mongodb-memory-server
- **Deploy:** Vercel (static frontend + Express as one serverless function under `/api`) + MongoDB Atlas

## Run locally
```bash
# backend (port 5000)
cd backend
npm install
cp .env.example .env          # set MONGODB_URI and JWT_SECRET
npm run dev                   # or: npm run dev:memory  (throwaway in-memory MongoDB, no Atlas needed)

# frontend (port 5173, proxies /api to :5000)
cd frontend
npm install
cp .env.example .env
npm run dev
```

## Tests
```bash
npm test --prefix backend
npm test --prefix frontend
```

## API (so far)
| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/health` | – | API + database status |
| POST | `/api/auth/register` | – | Create account → JWT |
| POST | `/api/auth/login` | – | Log in → JWT |
| GET | `/api/auth/me` | Bearer | Current user + settings |
| POST | `/api/investigations/preview` | Bearer | Parse an `.eml` upload or pasted email; nothing saved, no external calls |
| POST | `/api/investigations` | Bearer | Full analysis of an upload or paste; `externalLookupConsent` gates TI and Gemini |
| GET | `/api/investigations` | Bearer | List (page, limit, riskLevel, status, feedbackLabel, q, sort) |
| GET / DELETE | `/api/investigations/:id` | Bearer | One investigation with its IOCs / delete it with its IOCs, reports and chat |
| PUT | `/api/investigations/:id/feedback` | Bearer | Analyst label + notes |
| GET | `/api/iocs` | Bearer | IOCs across your investigations (type, reputationStatus, q, investigationId) |
| GET | `/api/iocs/export` | Bearer | CSV or JSON export, defanged by default, max 5000 rows |
| GET | `/api/threat-intel` · `/status` · POST `/lookup` | Bearer | Cached TI results, provider status, manual lookup |
| GET | `/api/metrics/dashboard?days=` | Bearer | Dashboard counts and trends |
| GET | `/api/settings/integrations` | Bearer | Which providers are configured (true/false only) |
| GET / PUT | `/api/settings/scoring` | Bearer | Per-user rule weights, category caps, risk bands |
| PUT | `/api/settings/preferences` | Bearer | User preferences |
| GET / POST / DELETE | `/api/assistant/:investigationId/messages` | Bearer | AI SOC assistant chat about one investigation (Gemini only with that investigation's consent) |
| POST / GET | `/api/reports` | Bearer | Generate (or regenerate) an incident report / list reports |
| GET | `/api/reports/:id` · `/pdf` · `/json` | Bearer | One report, as a PDF or JSON download (IOCs defanged) |

Every route returns 404 for another user's data. The API never returns keys or secrets.

## Known limitations
- React Router is pinned to 6.x by the project spec. `npm audit` reports advisories for 6.x (open redirect via backslash paths in `<Link>`/`navigate`, SSR hydration, a matchPath ReDoS). PhantomX does not use SSR and never navigates to user-supplied paths; an upgrade to v7 is tracked for a later phase.
- Vercel caps request bodies at 4.5 MB, so the production `.eml` upload limit is 4 MB (`MAX_EML_BYTES`); 5 MB locally.
