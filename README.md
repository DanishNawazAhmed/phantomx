# PhantomX

**AI-powered phishing detection, email forensics & threat intelligence platform** for Tier 1/Tier 2 SOC workflows.
Deterministic forensics, email-authentication analysis and real threat-intel lookups drive the verdict; Google Gemini only explains and correlates evidence and can never override the deterministic risk score.

> Status: **Phase 3 of 9 — forensics core** (email parsing + safe preview, SPF/DKIM/DMARC header forensics, 25 deterministic detection rules, IOC extraction/export). Threat intel, Gemini and scoring arrive in Phase 4.
> Full specification: [`docs/SPEC.md`](docs/SPEC.md) · Approved design: [`docs/phase1/`](docs/phase1/)

## Stack
- **Frontend:** React 18, Vite, Tailwind CSS v4, React Router 6, Recharts, lucide-react, DOMPurify
- **Backend:** Node.js 20+ (ESM), Express 4, Zod, Mongoose (MongoDB Atlas), JWT, helmet, express-rate-limit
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

## Known limitations
- React Router is pinned to 6.x by the project spec. `npm audit` reports advisories for 6.x (open redirect via backslash paths in `<Link>`/`navigate`, SSR hydration, a matchPath ReDoS). PhantomX does not use SSR and never navigates to user-supplied paths; an upgrade to v7 is tracked for a later phase.
- Vercel caps request bodies at 4.5 MB, so the production `.eml` upload limit is 4 MB (`MAX_EML_BYTES`); 5 MB locally.
