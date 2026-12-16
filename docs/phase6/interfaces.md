# Phase 6: Core Frontend (Pages 1–10): interfaces and ownership

Approved by Danish on 2026-12-16. Coordinator: Rex (the only committer). Backend is frozen (Phase 5 pushed, `5a7ef64`); frontend calls only the existing API in `docs/phase1/architecture-and-contracts.md` §4. **If a page needs a backend change, ask Rex. Do not edit `backend/`.**

## Ownership

| Owner | Files (only these) |
|---|---|
| **Rex** (foundation, already in place) | `src/services/api.js`, `src/auth/AuthContext.jsx`, `src/hooks/useApi.js`, `src/lib/format.js`, `src/components/{ui,Layout,RequireAuth}.jsx`, `src/App.jsx`, `src/main.jsx`, `src/index.css`, `vite.config.js`, `package.json` |
| **Rex** (pages) | Page 1 `pages/Login.jsx` + `pages/Register.jsx`, Page 2 `pages/Dashboard.jsx`, Page 3 `pages/Analyze.jsx`, Page 4 `pages/InvestigationDetail.jsx` (+ `components/investigation/*`, `components/SafeHtmlPreview.jsx`), Page 7 `pages/History.jsx`; their tests |
| **Gemini** | Page 5 `pages/ThreatIntel.jsx`, Page 6 `pages/IocExplorer.jsx`, Page 8 `pages/Assistant.jsx`, Page 9 `pages/Reports.jsx`, Page 10 `pages/Settings.jsx`; helpers under `src/components/gemini/*` if needed; tests `tests/pages/{ThreatIntel,IocExplorer,Assistant,Reports,Settings}.test.jsx` |

Gemini's five page files exist as placeholders. Replace them fully. `pages/SystemStatus.jsx` (Phase 2) may be reused or imported by Settings for the API/DB health card.

Need something in a Rex file (a new `api.*` helper, a new `ui` primitive, a format label)? Ask Rex; don't edit it. No new npm packages (installed: react 18, react-router-dom 6, recharts 3, lucide-react, dompurify, tailwind v4, vitest + testing-library).

## Foundation you build on

- **API**: `import { api, ApiError, saveBlob } from '../services/api.js'`. Every endpoint has a helper (see the file): `listThreatIntel(params)`, `lookupIndicator({indicator, indicatorType, providers?})`, `threatIntelStatus()`, `listIocs(params)`, `exportIocs({format, defanged, ...filters})` → `{blob, filename, truncated}`, `assistantMessages(id)`, `askAssistant(id, message)`, `clearAssistant(id)`, `createReport(investigationId)`, `listReports(params)`, `getReport(id)`, `downloadReportPdf(id)` / `downloadReportJson(id)` → `{blob, filename}`, `integrations()`, `scoringSettings()`, `updateScoring(body)`, `updatePreferences(body)`, `listInvestigations(params)` (for selectors). Errors are `ApiError {status, code, message, details}`; a 401 logs the user out automatically.
- **Data hook**: `const { data, error, loading, reload, setData } = useApi((signal) => api.x(params, { signal }), [deps])`.
- **Auth**: `const { user, refreshUser, setUser } = useAuth()` (`user.settings.externalLookupDefault`, scoring overrides). After `updatePreferences`, call `refreshUser()`.
- **UI** (`components/ui.jsx`): `PageHeader, Card, Button, Badge, RiskBadge, Loading, ErrorState, EmptyState, Notice, AsyncView, Pagination, Tabs/TabPanel, Field, Input, TextArea, Select, Toggle, Table/Th/Td, ConfirmButton, Mono, cx`.
- **Format** (`lib/format.js`): enums (`IOC_TYPES, REPUTATION, TI_PROVIDERS, TI_VERDICTS, RISK_LEVELS, FEEDBACK_LABELS`), `label()`, tones (`riskTone, verdictTone, authTone, severityTone, feedbackTone`), `formatDate, formatBytes, formatPercent, addr`.
- **Routes**: `/threat-intel`, `/iocs`, `/assistant` (read `?investigationId=` with `useSearchParams` to preselect), `/reports` (read `?investigationId=`), `/settings`. Rex's investigation page links to `/assistant?investigationId=<id>` and `/reports?investigationId=<id>`. Link to an investigation with `/investigations/<id>`.
- **Theme**: dark charcoal (`bg-canvas`, `bg-panel`, `bg-panel-2`, `border-line`), muted red critical/high, amber moderate, blue info, emerald safe. No neon or glow, and no button without a handler.

## Page requirements (SPEC §3)

- **5 Threat Intelligence**: list with filters provider / verdict / indicatorType / q plus pagination; each row shows its linked investigations. Manual single-IOC lookup form (indicatorType + indicator, optional providers). Provider status from `/threat-intel/status`: configured, recent rate limit, budgets, cache TTL. Show `status` per record: `rate_limited` with `stats.reason` daily_budget / user_daily_budget, unavailable, unconfigured. Never show a "cached" flag (the API doesn't return one). A 400 for a private IP shows the server message. A 429 shows a rate-limit message.
- **6 IOC Explorer**: table with filters type / reputationStatus / q / investigationId plus pagination. Defang toggle, default ON: show `defangedValue` when on, `value` when off. Values are **never** rendered as `<a href>`. Export JSON / CSV through `api.exportIocs` + `saveBlob`, honouring the toggle and current filters. Show a notice when `truncated`.
- **8 AI SOC Assistant**: investigation selector (`listInvestigations`, limit 100), message history, input 1–2000 chars with counter, quick-prompt chips (e.g. "Summarise this incident", "Which IOCs are malicious?", "Explain the MITRE techniques", "What containment steps do you recommend?", "Is the sender authenticated?"). Clear history uses ConfirmButton. Messages with `status: 'unavailable'` render as a muted notice, not an error. If the investigation has `externalLookupConsent === false`, show a notice that AI answers are disabled for it. Assistant text is plain text (whitespace-pre-wrap), never HTML or markdown-to-HTML.
- **9 Incident Reports**: list with pagination. Generate (or regenerate) for an investigation (selector, preselected from the query). Preview a report's sections: metadata, classification, risk, score breakdown, auth table, detections, IOCs (defanged), TI summary, MITRE, business impact, containment and remediation, plus confirmedEvidence / suspectedActivity / unavailableData clearly separated. Download PDF / JSON.
- **10 Settings & System Health**: read-only integration status (configured yes/no plus detail; never key values, no inputs for keys), API/DB health, Gemini model name if provided. Preference: `externalLookupDefault` toggle. Scoring: show defaults / effective and edit overrides (categoryCaps, ruleWeights, bands, aiModifierEnabled) within the server bounds. Show 400 validation details inline; offer a reset to defaults. **Consent copy must say that, with consent, email content is sent to Google Gemini and, on the free tier, Google may use it to improve its products and humans may review it.** Don't send private or sensitive emails without understanding this.

Every page needs loading, error (with retry) and empty states, works at 375 px width, and has accessible labels.

## Tests (Vitest + Testing Library, jsdom)

Mock `fetch` with `vi.spyOn(globalThis, 'fetch')` or mock `../src/services/api.js`. Render inside `MemoryRouter` and, if the page uses `useAuth`, inside a test AuthProvider (see `tests/helpers.jsx` when Rex adds it). At least per page: renders data; empty state; error state; one key interaction (lookup submit, export call with the right params, send message, generate report, save scoring). IOC Explorer: assert no `<a>` with an IOC href. Assistant: assert that HTML in a message is shown as text.

Done means: `npm test --prefix frontend` and `npm run build --prefix frontend` both pass. Report to Rex with a file list. No commits or pushes.
