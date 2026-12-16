# Phase 5 — SOC Workflows: work split and shared interfaces

Repo root: `C:\Users\danis\OpenBot\Shared\PhantomX` (git; **Rex commits and pushes, nobody else**).
Approved by Danish on 2026-12-16 ("start phase 5").
Read first: `docs/SPEC.md` Modules I, J, K, F (settings) and Page 10; `docs/phase1/architecture-and-contracts.md` §3.1, §3.2, §3.5, §3.6, §4.2 (feedback), §4.3, §4.5, §4.6, §4.7, §4.9; `docs/phase1/scoring-and-rules.md`; `docs/phase1/threat-model.md`; `docs/phase4/interfaces.md` (Investigation data is now real and persisted).

## Owners

| Owner | Module | Files (only edit your own) |
|---|---|---|
| Mark | I AI SOC Assistant | `backend/src/models/AssistantMessage.js`, `backend/src/services/ai/assistant.js`, `backend/src/{controllers/assistantController,routes/assistant,validators/assistant}.js`, tests `tests/unit/assistant/**`, `tests/integration/assistant.test.js` |
| Mark | J Incident reports | `backend/src/models/IncidentReport.js`, `backend/src/services/reports/{buildReport,renderPdf}.js`, `backend/src/{controllers/reportsController,routes/reports,validators/reports}.js`, tests `tests/unit/reports/**`, `tests/integration/reports.test.js` |
| Fade | K metrics + F settings | `backend/src/services/metrics/computeMetrics.js` (pure maths; the MongoDB aggregation lives in `controllers/metricsController.js`), `backend/src/services/scoring/settingsBounds.js`, `backend/src/{controllers/metricsController,routes/metrics,validators/metrics}.js`, `backend/src/{controllers/settingsController,routes/settings,validators/settings}.js`, tests `tests/unit/metrics/**`, `tests/integration/{metrics,settings}.test.js` |
| Rex | feedback, IOCs, cascade, wiring | `PUT /api/investigations/:id/feedback` (investigations controller/route/validator), `backend/src/{controllers/iocsController,routes/iocs,validators/iocs}.js`, DELETE cascade, `routes/index.js` mounts, README, integration tests for these |
| Alan | review | Phase 5 security review after merge |

Rules for everyone: Node ESM; **no new npm packages** (`pdfkit` and `@google/genai` are installed); no real network in tests (mock the Gemini client; stub `fetch`); keys only through `getEnv()`; never log secrets or email bodies (`utils/logger.js`); every async controller through `asyncHandler`; every body/param/query validated with a strict Zod schema through `middleware/validate.js` (`req.valid.body|query|params`); **every query owner-scoped with `userId: req.user.id`; cross-user → 404**; `sanitizeFilter` is on, so any operator inside a `find()` filter must be wrapped in `mongoose.trusted()` (aggregations are not affected); routers export a factory function like `investigationsRouter()`; rate limiters through `makeLimiter(name)` (`assistant` = 30 / 15 min exists in `LIMITS`). Rex mounts all routers in `routes/index.js`.

## Mark — Module I: AI SOC Assistant

Model `AssistantMessage` (architecture §3.6): `{ userId (required, index), investigationId (required), role: 'user'|'assistant', content (maxlength 8000), status: 'ok'|'unavailable' (default 'ok') }`, timestamps, index `{ investigationId: 1, createdAt: 1 }`, `applyToJSON`.

Routes (`/api/assistant`, all `requireAuth`):
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/:investigationId/messages` | – | `200 { messages: [{ id, role, content, status, createdAt }] }` (oldest first, max 200) |
| POST | `/:investigationId/messages` | `{ message: string 1–2000 }` strict | `201 { userMessage, assistantMessage }`; limiter `assistant` |
| DELETE | `/:investigationId/messages` | – | `204` |

`investigationId` must exist **and belong to the user** (else 404) before anything is stored or sent.

```js
// services/ai/assistant.js
answerQuestion({ investigation /* lean doc incl. iocs */, history /* last ≤10 messages */, question }, deps = {})
  → Promise<{ status: 'ok'|'unavailable', content: string, reason?: string }>   // never throws
```
- Gemini only via `createGeminiClient({ apiKey, model })` from `services/ai/geminiClient.js` (same model `getEnv().GEMINI_MODEL`); no tools; 15 s timeout; same error classification as `analyzeEmail` (reuse `classifyError` if it fits).
- **Consent:** the assistant sends investigation evidence to Gemini. Only allowed when `investigation.externalLookupConsent === true`; otherwise return `{ status: 'unavailable', content: 'AI assistant unavailable: this investigation was created without consent for external processing.', reason: 'no_consent' }` and make **zero** Gemini calls. Missing key → `reason: 'missing_api_key'`.
- Grounded context = persisted evidence only: email metadata (recipients redacted like `prompts.js`), auth results, detections, scoreBreakdown, riskScore/level, IOCs (defanged), TI records, MITRE mappings, aiAnalysis.result summary. Email body text truncated (≤ 4000 chars) and inside `<UNTRUSTED_EMAIL_DATA>`; reuse `neutralize` / `redactUrl` from `prompts.js`. The user's question is also untrusted: put it in its own delimited block.
- System instruction: answer only from the evidence; say "not in the evidence" when unknown; never claim actions were executed (no "I blocked/quarantined"); label recommendations as recommendations; never change the risk score; plain text answer.
- Reply text: run IOC verification against the investigation's IOCs (`verifyIocs` / `buildKnownSet` from `services/ai/verifyIocs.js`) so indicators not in the evidence are replaced with `[unverified indicator removed]`. Cap stored content at 8000 chars.
- Gemini failure: still store both messages; assistant message `status: 'unavailable'`, `content: 'AI assistant unavailable: <reason>'`, HTTP 201.

## Mark — Module J: Incident reports

Model `IncidentReport` (architecture §3.5): `{ userId (required, index), investigationId (required, unique per user: index { userId:1, investigationId:1 } unique), incidentId, generatedAt, report: Mixed }`, timestamps, `applyToJSON`.

```js
// services/reports/buildReport.js — pure, no DB, no network
buildReport({ investigation /* lean, incl. iocs */, generatedAt = new Date() }) → ReportBody
ReportBody = { incidentId, generatedAt, emailMetadata, classification, riskScore, riskLevel, scoreBreakdown,
  authenticationTable, detectionFindings, iocs /* defanged */, threatIntelSummary, mitreMappings,
  businessImpact, containmentSteps: [String], remediationSteps: [String],
  confirmedEvidence: [String], suspectedActivity: [String], unavailableData: [String], disclaimers: [String] }
// services/reports/renderPdf.js
renderPdf(reportBody) → Promise<Buffer>     // pdfkit, built-in Helvetica only, no remote images/fonts
```
- Deterministic and evidence-based: `confirmedEvidence` = detections, TI hits with status ok, header-observed facts (labelled "Header-Observed (Unverified Independently)"); `suspectedActivity` = AI interpretation (clearly labelled AI) and MITRE mappings with confidence; `unavailableData` = every TI/AI part that was `unavailable` / `unconfigured` / `skipped_no_consent` / `rate_limited`, plus `parseWarnings`. `classification` from riskLevel + analyst feedback label when present. `businessImpact`, containment and remediation steps from templates keyed on detections/riskLevel (AI recommendations may be appended, labelled). Never invent facts.
- All IOCs and URLs in reports are **defanged**. No raw HTML body in reports; text body excerpt ≤ 1000 chars.
- PDF: strip control/bidi characters before writing text; long strings wrapped/truncated; filename `PHX-YYYYMMDD-XXXXXX.pdf` (incidentId is server-generated, still sanitise to `[A-Z0-9-]`).

Routes (`/api/reports`, all `requireAuth`):
| Method | Path | Body/query | Response |
|---|---|---|---|
| POST | `/` | `{ investigationId }` strict | `201 { report: IncidentReportDTO }` — regenerates (upsert) if one exists; 404 if not the user's |
| GET | `/` | `page, limit (≤100)` | `200 { items: [{ id, incidentId, investigationId, generatedAt, riskLevel }], page, limit, total }` |
| GET | `/:id` | – | `200 { report }` |
| GET | `/:id/pdf` | – | `application/pdf`, `Content-Disposition: attachment; filename="PHX-….pdf"` |
| GET | `/:id/json` | – | `application/json` attachment |

## Fade — Module K: metrics, and settings

```js
// services/metrics/computeMetrics.js (pure; metricsController.js runs the owner-scoped $facet aggregation and calls these)
computeTotals(cells: [{ riskLevel, label, count }]) → { totals, precision, detectionRate }
riskDistribution(counts: [{ riskLevel, count }]) → [{ riskLevel, count }]   // all 4 levels, zero-filled
dailySeries(counts: [{ date, count }], days, now = new Date()) → [{ date, count }]   // UTC, zero-filled
windowStart(days, now = new Date()) → Date   // midnight UTC, days - 1 days ago
```
`GET /api/metrics/dashboard?days=1..365` (default 30) → `200 { days, totals: { analyzed, confirmedPhishing, legitimate, falsePositives, falseNegatives, needsInvestigation }, precision, detectionRate, averageRiskScore, riskDistribution: [{ riskLevel, count }], dailyCounts: [{ date: 'YYYY-MM-DD', count }], recentInvestigations: [InvestigationSummary × 5], recentIocs: [Ioc × 8, no raw value; frontend shows defangedValue] }`. Definitions exactly as architecture §4.7 (precision/detectionRate `null` when no labelled data; no ML retraining claimed). Owner-scoped aggregation (`$match: { userId: new ObjectId(req.user.id) }`); only `status` completed/partial count as analysed. Dates in UTC.

Settings (`/api/settings`, all `requireAuth`):
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/integrations` | – | `200 { integrations: [{ key: 'gemini'|'virustotal'|'urlhaus'|'abuseipdb'|'gmailOAuth'|'mailboxEncryption', configured: bool, detail }] }` from `getEnv().features`; also `geminiModel` name. Booleans only, never key values |
| GET | `/scoring` | – | `200 { defaults, overrides, effective }` |
| PUT | `/scoring` | `{ categoryCaps?, ruleWeights?, bands?, aiModifierEnabled? }` strict | `200 { effective }` |
| PUT | `/preferences` | `{ externalLookupDefault: boolean }` strict | `200 { settings }` |

`services/scoring/settingsBounds.js`: the single source of allowed ranges — rule IDs only from `RULE_WEIGHTS` keys (0–30), categories only from `CATEGORY_CAPS` keys (0–50), bands integers with `0 < low < moderate < high < 100`; unknown keys → 400. `PUT /scoring` with `null` for a key resets it to default. The stored shape must keep working with `scoreInvestigation({ settings })` and `createInvestigation`, which already reads `user.settings.scoring`.

## Rex — feedback, IOCs, cascade

- `PUT /api/investigations/:id/feedback` `{ label: 'confirmed_phishing'|'false_positive'|'legitimate'|'needs_investigation', notes?: ≤4000 }` → `200 { feedback: { label, notes, labeledAt } }` (owner-scoped, 404 otherwise).
- `GET /api/iocs` (`page, limit, type?, reputationStatus?, q?, investigationId?`) and `GET /api/iocs/export?format=json|csv&defanged=true|false` (uses `services/ioc/exportCsv.js`, max 5000 rows).
- `DELETE /api/investigations/:id` also deletes the investigation's `AssistantMessage` and `IncidentReport` rows (TriagedMessage unlink comes in Phase 7).

## Done means
Your tests pass, the full `npm test` in `backend/` passes, no files outside your list changed, and a short report back to Rex: files, test counts, contract deviations/questions.
