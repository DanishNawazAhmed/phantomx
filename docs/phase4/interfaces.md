# Phase 4 — Threat Intel, Gemini, MITRE & Scoring: work split and shared interfaces

Repo root: `C:\Users\danis\OpenBot\Shared\PhantomX` (git; **Rex commits and pushes, nobody else**).
Read first: `docs/SPEC.md` Modules D, E, F, H; `docs/phase1/architecture-and-contracts.md` §1 pipeline, §3.2 Investigation, §3.3 Ioc, §3.4 ThreatIntelCache, §4.2 + §4.4; `docs/phase1/scoring-and-rules.md` §1–4; `docs/phase1/threat-model.md`; `docs/phase3/interfaces.md` (ParsedEmail, analyzeAuth, runRules, extractIocs shapes — now implemented).

## Owners

| Owner | Module | Files (only edit your own) |
|---|---|---|
| Timmy | E threat intel | `backend/src/services/threat-intelligence/**`, `backend/src/models/ThreatIntelCache.js`, `backend/src/{controllers/threatIntelController,routes/threatIntel,validators/threatIntel}.js`, tests `tests/unit/ti/**`, `tests/integration/threatIntel.test.js` |
| Ghost | D Gemini + H MITRE | `backend/src/services/ai/{geminiClient,analysisSchema,prompts,analyzeEmail,verifyIocs}.js`, `backend/src/services/mitre/mapMitre.js`, `backend/src/config/mitre.js`, tests `tests/unit/ai/**`, `tests/unit/mitre/**` |
| Fade | F scoring + pipeline | `backend/src/services/scoring/{scoreInvestigation,bands}.js`, `backend/src/services/pipeline/runInvestigation.js`, tests `tests/unit/scoring/**`, `tests/unit/pipeline/**` |
| Rex | persistence + routes | `backend/src/models/{Investigation,Ioc}.js`, investigations create/list/get/delete in `controllers/investigationsController.js` + `routes/investigations.js` + `validators/investigations.js`, `utils/incidentId.js`, `routes/index.js`, integration tests |
| Alan | review | security review after merge |

Everyone: Node ESM, no new npm packages without asking Rex (`@google/genai` is installed; use global `fetch` for TI), **no real network calls in tests** (mock `fetch` with `vi.stubGlobal` / mock the Gemini client), never log keys (use `utils/logger.js`), keys only from `getEnv()`. Errors and timeouts are never "clean". Vercel function limit is 60 s, so the whole pipeline must finish well within it.

## Pipeline order (Fade's `runInvestigation`)

```
parseEmail → analyzeAuth → runRules → extractIocs
  → runThreatIntel   (only if consent)        [Timmy]
  → mapMitre                                  [Ghost]
  → scoreInvestigation(ai = null)             [Fade]  → base score
  → analyzeEmail (Gemini, only if consent)    [Ghost]
  → scoreInvestigation(ai = aiAnalysis)       [Fade]  → final score
```

## Shared shapes

### Timmy — `services/threat-intelligence/index.js`
```js
runThreatIntel({ parsed, auth, rules, iocs, consent }) → Promise<{ threatIntel: TiRecord[], tiBudget }>
// consent=false → { threatIntel: [], tiBudget: { virusTotalUsed:0, urlhausUsed:0, abuseIpdbUsed:0, skipped:[{indicator:'*', reason:'no_consent'}] } }
lookupIndicator({ indicator, indicatorType, providers? }) → Promise<TiRecord[]>     // on-demand, used by POST /threat-intel/lookup
TiRecord = { provider: 'virustotal'|'urlhaus'|'abuseipdb', indicator, indicatorType: 'url'|'domain'|'ipv4'|'sha256',
             status: 'ok'|'not_found'|'rate_limited'|'unavailable'|'unconfigured'|'error',
             verdict: 'malicious'|'suspicious'|'clean'|'unknown', stats, checkedAt, cached }
// stats (kept small): VT → { malicious, suspicious, harmless, undetected }; URLhaus → { urlStatus, threat, tags }; AbuseIPDB → { abuseConfidenceScore, totalReports, countryCode }
```
Budgets per investigation: VT 4 (priority sha256 → rule-flagged URLs → sender domain), URLhaus 5 unique URLs, AbuseIPDB 3 unique public IPv4. Per-provider request timeout ≤ 8 s; run providers in parallel; whole TI step ≤ 20 s. URLs go through `sanitizeUrl` (strip token/code/auth/key/session/reset/password/sig; domain-only for reset/auth links) and `isPublicUrlHost` before any request. Skip reserved/documentation names and IPs for real lookups (`.test`, `.example`, `.invalid`, `.localhost`, `example.com/.net/.org`, 192.0.2/24, 198.51.100/24, 203.0.113/24) with skipped reason `reserved_for_documentation`. Cache: only `ok`/`not_found`, 6 h TTL, global, keyed `{provider, indicatorType, indicator}`.

### Ghost — `services/mitre/mapMitre.js`
```js
mapMitre({ parsed, auth, rules, iocs, threatIntel }) → MitreMapping[]
MitreMapping = { techniqueId, name, tactic, confidence: 'low'|'medium'|'high', supportingEvidence: [String], explanation }
```
Only the 8 allowlisted techniques (SPEC Module H) in `config/mitre.js`; each mapping needs at least one concrete evidence item (rule ID, attachment, URL, TI hit) — never from an isolated keyword.

### Ghost — `services/ai/analyzeEmail.js`
```js
analyzeEmail({ parsed, auth, rules, iocs, threatIntel, mitreMappings, baseScore, consent }) → Promise<AiAnalysis>
AiAnalysis = { status: 'completed'|'unavailable'|'unconfigured'|'skipped_no_consent', reason?, model?,
               result?, unverifiedIocsDropped: [String], confidenceModifier: Number /* integer proposal, Ghost clamps to -10..10 */ }
```
`result` = architecture §3.2 aiAnalysis.result (Zod-validated). Untrusted email data wrapped in `<UNTRUSTED_EMAIL_DATA>…</UNTRUSTED_EMAIL_DATA>`, body truncated, `response.text` property, 15 s timeout, 429/missing key/invalid JSON → status unavailable/unconfigured with reason; never throws. `result.mitreMappings` filtered to the allowlist; IOCs Gemini mentions that are not in `iocs` go to `unverifiedIocsDropped`. No tools/function calling.

### Fade — `services/scoring/scoreInvestigation.js`
```js
scoreInvestigation({ rules, auth, threatIntel, ai /* AiAnalysis|null */, settings /* User.settings.scoring or undefined */ })
  → { riskScore, riskLevel: 'low'|'moderate'|'high'|'critical', scoreBreakdown: ScoreItem[], baseScore }
ScoreItem = { factorId, category, source: 'rule'|'auth'|'threatIntel'|'ai', label, pointsRaw, pointsApplied, capApplied, justification }
```
Exactly per scoring-and-rules.md §1–4 (cap trimming order, one-indicator-one-score, AI clamp ±10, AI only when status 'completed' and `aiModifierEnabled`, AI cannot raise a base score of 0). Per-user overrides: `settings.categoryCaps`, `settings.ruleWeights`, `settings.bands` (Maps or plain objects).

### Fade — `services/pipeline/runInvestigation.js`
```js
runInvestigation({ input /* Buffer|string */, consent, settings, maxBytes, source })
  → Promise<{ investigation: InvestigationData, iocs: IocCandidate[] }>
```
Pure orchestration, **no database writes** (Rex's controller persists). `InvestigationData` = every field of architecture §3.2 except `userId`, `incidentId`, `feedback`: `source, status ('completed', or 'partial' when any TI record is unavailable/rate_limited/error or AI is unavailable), externalLookupConsent, email, headers {raw, receivedHops}, authResults, detections, threatIntel, tiBudget, mitreMappings, riskScore, riskLevel, scoreBreakdown, aiAnalysis`, plus `parseStatus`/`parseWarnings`. Stored `headers.raw` capped (≤ 300 entries, each value ≤ 4 KB) for Mongo's 16 MB limit. `reputationStatus` of each IOC updated from TI verdicts (worst verdict wins; unchecked stays `not_checked`). TI or Gemini failure never throws.

### Rex — HTTP (architecture §4.2)
`POST /api/investigations` (upload or JSON + `externalLookupConsent`), `GET /api/investigations` (paged, filters), `GET /api/investigations/:id`, `DELETE /api/investigations/:id` — all scoped to `req.user.id` (IDOR tests). Saves `status: 'processing'` first, then updates with the pipeline result; on crash sets `failed`.
