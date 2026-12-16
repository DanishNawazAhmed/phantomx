# Phase 4: provider API fact-check

Checked 2026-12-15 against official docs only (VirusTotal docs, abuse.ch, AbuseIPDB docs, Google AI Studio docs, and the installed `@google/genai` 3.9.0 source/typings). Each fact has a source. "Not documented" means the official pages do not say it; code should handle that case defensively rather than assume.

## ⚠ Mismatches and risks vs `docs/SPEC.md` / `docs/phase4/interfaces.md`

> **Update 2026-12-16:** ⚠1 and ⚠2 are resolved. `.env.example`/`env.js` default to `gemini-3.8-flash`, `package.json` engines say `>=22`, and `SPEC.md` plus `phase1/architecture-and-contracts.md` were updated to match.

1. **⚠ Default model `gemini-2.5-flash` is past its shutdown date.** Google's deprecations table lists `gemini-2.5-flash` with shutdown **December 1, 2026**, replacement `gemini-3.5-flash-lite`, and says "Effective December 1, 2026, the endpoint automatically routes API requests to `gemini-3.5-flash-lite`." So SPEC line 19 and `.env.example` (`GEMINI_MODEL=gemini-2.5-flash`) now silently get a different (Lite) model. **Suggest** `GEMINI_MODEL=gemini-3.8-flash` (newest stable Flash, released 2026-09-02, has a free tier). Source: https://aistudio.google.com/docs/deprecations, https://aistudio.google.com/docs/models, https://aistudio.google.com/docs/pricing
2. **⚠ `@google/genai` 3.x needs Node 22+, the repo says Node 20.** Installed and latest npm version is **3.9.0** (published 2026-12-10), whose `package.json` has `"engines": {"node": ">=22.0.0"}`. The SDK README: "Starting from SDK version 3.0.0, Node.js version 22 or later is required." SPEC line 21 says "native Node 20 `fetch`" and `backend/package.json` has `"engines": {"node": ">=20"}`. Bump engines to `>=22` and set Vercel's Node.js version to 22 or newer. Source: `npm view @google/genai version engines`, https://github.com/googleapis/js-genai
3. **⚠ Google now steers new code to the Interactions API.** The official structured-output JS example uses `client.interactions.create({ ..., response_format: { type: 'text', mime_type: 'application/json', schema } })`, not `generateContent`, and the SDK README says "Use the Interactions API for new code." `ai.models.generateContent` (what SPEC/interfaces use) is still fully supported in 3.9.0, so this is not a blocker; just know the official docs examples won't match our code. Source: https://aistudio.google.com/docs/structured-output, https://googleapis.github.io/js-genai/release_docs/index.html
4. **⚠ Free-tier Gemini data is used by Google and may be read by human reviewers.** The terms say for Unpaid Services Google "uses the content you submit … to provide, improve, and develop Google products" and "human reviewers may read, annotate, and process your API input and output." PhantomX sends email content to Gemini, so the consent text in the UI should say this plainly. Also: users must be 18+, and only Paid Services may be used when serving users in the EEA, Switzerland or the UK. Source: https://aistudio.google.com/docs/terms
5. **⚠ VirusTotal: 4 lookups per investigation = the whole per-minute quota.** Public API is 4 requests/minute and 500/day. Two investigations within one minute will hit `429`. SPEC already maps 429 → `rate_limited`, so behaviour is correct, but expect `partial` investigations when testing quickly. Source: https://docs.virustotal.com/reference/public-vs-premium-api
6. **⚠ VirusTotal: 429 has two error codes.** Handle both `QuotaExceededError` and `TooManyRequestsError` as `rate_limited` (key off HTTP status 429, not the code string). Source: https://docs.virustotal.com/reference/errors
7. **⚠ VirusTotal and AbuseIPDB free tiers forbid commercial use.** Fine for a portfolio project; never offer PhantomX as a paid or business service on these keys. Sources: https://docs.virustotal.com/reference/public-vs-premium-api, https://www.abuseipdb.com/legal (section 7)
8. **⚠ URLhaus: missing-key and error responses are not documented.** No HTTP status or `query_status` for a missing/invalid Auth-Key is documented, and `query_status` has more values than `ok`/`no_results` (`invalid_url`, `http_post_expected`, …). Treat anything other than HTTP 200 + `ok`/`no_results` as `error` (never `clean`). Source: https://urlhaus-api.abuse.ch/
9. **⚠ Gemini 429 is not retried by default, and timeouts are not `ApiError`s.** In 3.9.0 retries only happen if you pass `httpOptions.retryOptions`; without it a 429 throws `ApiError` with `status: 429` straight away (good for the 15 s budget). A timeout or abort throws the native `AbortError` (`err.name === 'AbortError'`), not `ApiError`, so catch both. Source: installed `node_modules/@google/genai/dist/node/index.mjs` (`apiCall`, `createAttemptSignal`, `throwErrorIfNotOK`) and `dist/genai.d.ts` (`HttpRetryOptions`).

Everything else in SPEC Module D/E and interfaces.md matches the docs.

---

## a) VirusTotal API v3

| Fact | Status | Evidence | Source |
|---|---|---|---|
| `GET https://www.virustotal.com/api/v3/urls/{id}` | ✓ | id param: "URL identifier or base64 representation of URL to scan (w/o padding)" | https://docs.virustotal.com/reference/url-info |
| id = base64url of URL, no `=` padding | ✓ | "The string resulting from encoding the URL in base64 (without the "=" padding)." Alternative id is "The SHA-256 of the canonized URL" (needs VT's canonicalisation, so base64 is simpler). | https://docs.virustotal.com/reference/url |
| `GET /api/v3/domains/{domain}` | ✓ | path param "Domain name", returns a Domain object | https://docs.virustotal.com/reference/domain-info |
| `GET /api/v3/files/{id}` | ✓ | id = "SHA-256, SHA-1 or MD5 identifying the file" | https://docs.virustotal.com/reference/file-info |
| `x-apikey` header | ✓ | "you must include the `x-apikey` header with your personal API key in all your requests." | https://docs.virustotal.com/reference/authentication |
| `data.attributes.last_analysis_stats` (URL, domain) | ✓ | integer counts: `harmless`, `malicious`, `suspicious`, `timeout`, `undetected` | https://docs.virustotal.com/reference/url-object, https://docs.virustotal.com/reference/domains-object |
| `last_analysis_stats` (file) | ✓ | the 5 above plus `confirmed-timeout`, `failure`, `type-unsupported` | https://docs.virustotal.com/reference/files, https://docs.virustotal.com/reference/analyses-object |
| Public API limits | ✓ | "The Public API is limited to 500 requests per day and a rate of 4 requests per minute." Daily quota resets 00:00 UTC. No monthly figure documented. | https://docs.virustotal.com/reference/public-vs-premium-api, https://docs.virustotal.com/reference/errors |
| Commercial / usage terms | ✓ | "The Public API must not be used in commercial products or services." and "must not be used in business workflows that do not contribute new files." Also: "a free service, available for any website or application that is free to consumers." The full ToS page did not render; nothing found on portfolio/academic use specifically. | https://docs.virustotal.com/reference/public-vs-premium-api, https://docs.virustotal.com/docs/api-overview |
| Error body | ✓ | `{"error": {"code": "<code>", "message": "<message>"}}` | https://docs.virustotal.com/reference/errors |
| 404 | ✓ | `NotFoundError`, HTTP 404, "The requested resource was not found." Example: `URL "…" not found`, so an unknown URL/domain/hash → 404 → `not_found`. | https://docs.virustotal.com/reference/errors |
| 429 | ✓ | `QuotaExceededError` (429): "You have exceeded one of your quotas (minute, daily or monthly)." and `TooManyRequestsError` (429): "Too many requests." | https://docs.virustotal.com/reference/errors |

Our `stats` subset `{ malicious, suspicious, harmless, undetected }` is valid for all three object types.

## b) URLhaus API v1 (abuse.ch)

| Fact | Status | Evidence | Source |
|---|---|---|---|
| `POST https://urlhaus-api.abuse.ch/v1/url/`, form body `url=…` | ✓ | "you must send a HTTP POST request" to `/v1/url/` with parameter `url`; example `wget --post-data="url=http://…"`. The Content-Type is not written out; `--post-data` sends `application/x-www-form-urlencoded`, so send that (e.g. `new URLSearchParams({ url })` as the fetch body). | https://urlhaus-api.abuse.ch/ |
| `Auth-Key` header mandatory | ✓ | "Whenever you interact with the URLhaus API, you must include the HTTP header `Auth-Key`". Announced: "Starting June 30, 2025, authentication will be mandatory." | https://urlhaus-api.abuse.ch/, https://abuse.ch/blog/community-first/ |
| Response without a key | Not documented | No status code or body is documented; treat as `error`. | https://urlhaus-api.abuse.ch/ |
| Free key | ✓ | "you can get one for free" at https://auth.abuse.ch/ . Sign in with GitHub, Google, LinkedIn, X, or an email one-time link (no Microsoft). Then "Save profile"; "In the 'Optional' section, you can now create an 'Auth-Key'." | https://auth.abuse.ch/, https://abuse.ch/blog/community-first/ |
| `query_status` | ✓ (more values) | `/v1/url/`: `ok`, `no_results`, `invalid_url`, `http_post_expected`. Other endpoints add `invalid_host`, `invalid_md5`, `invalid_sha256`, `http_get_expected`. | https://urlhaus-api.abuse.ch/ |
| `url_status` | ✓ | `online`, `offline`, `unknown` | https://urlhaus-api.abuse.ch/ |
| `threat` | ✓ | only documented value: `malware_download` | https://urlhaus-api.abuse.ch/ |
| `tags` | ✓ | array of strings in the docs; `null` not documented, so default to `[]` | https://urlhaus-api.abuse.ch/ |
| Other fields | info | `id`, `urlhaus_reference`, `host`, `date_added`, `last_online`, `blacklists` (`surbl`, `spamhaus_dbl`), `reporter`, `larted`, `takedown_time_seconds`, `payloads[]` (max 100) | https://urlhaus-api.abuse.ch/ |
| Rate limit / terms | partial | No numeric limit. "Free of charge under the fair use principles"; commercial/for-profit use "may require a paid subscription" (Spamhaus). Portal banner: high-volume accounts "may be temporarily limited for up to 72 hours". | https://urlhaus.abuse.ch/api/, https://abuse.ch/terms-of-use/ (§3.2, §4.1), https://auth.abuse.ch/ |

## c) AbuseIPDB API v2

| Fact | Status | Evidence | Source |
|---|---|---|---|
| `GET https://api.abuseipdb.com/api/v2/check?ipAddress=…&maxAgeInDays=…` | ✓ | `ipAddress` required; `maxAgeInDays` optional, **default 30**, min 1, max 365 (SPEC's explicit `90` is valid); optional `verbose` adds reports + country name | https://docs.abuseipdb.com/ (CHECK Endpoint) |
| Headers `Key` + `Accept: application/json` | ✓ | examples: `-H "Key: YOUR_OWN_API_KEY" -H "Accept: application/json"`; header form "is recommended" over query string | https://docs.abuseipdb.com/ |
| `abuseConfidenceScore`, `totalReports`, `countryCode` | ✓ | all under `data`. `totalReports` "is a sum of the reports within `maxAgeInDays`". 0–100 range is shown by example, not stated outright. Other fields: `isPublic`, `ipVersion`, `isWhitelisted` (may be `null`), `usageType`, `isp`, `domain`, `hostnames`, `isTor`, `numDistinctUsers`, `lastReportedAt`. | https://docs.abuseipdb.com/ |
| Free daily limit | ✓ | Free ("Individual") plan: "1,000 IP Checks & Reports / Day"; docs table: `check` 1,000/day | https://www.abuseipdb.com/pricing, https://docs.abuseipdb.com/ (API Daily Rate Limits) |
| 429 | ✓ | "Upon reaching your daily limit, you will receive a HTTP 429 Too Many Requests status." Headers: `Retry-After` (seconds), `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (epoch). Body: `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded…","status":429}]}` | https://docs.abuseipdb.com/ |
| Terms | ✓ | "You may not use Free plans for commercial purposes"; free plans are for "non-commercial personal projects". No multiple accounts to raise quota. | https://www.abuseipdb.com/legal (§6, §7) |

## d) `@google/genai`

Installed `^3.9.0` = latest on npm (3.9.0, 2026-12-10; `npm view @google/genai`). Requires Node ≥ 22 (see ⚠2).

| Fact | Status | Evidence | Source |
|---|---|---|---|
| `new GoogleGenAI({ apiKey })` | ✓ | `new GoogleGenAI({apiKey: 'GEMINI_API_KEY'})`; in Node, `new GoogleGenAI({})` also reads `GEMINI_API_KEY` | https://googleapis.github.io/js-genai/release_docs/index.html |
| `ai.models.generateContent({ model, contents, config })` | ✓ | README + typings example `ai.models.generateContent({ model: 'gemini-3.8-flash', contents: '…' })` | same, and `dist/genai.d.ts` |
| `config.systemInstruction` | ✓ | `GenerateContentConfig.systemInstruction?: ContentUnion` | `dist/genai.d.ts` (`GenerateContentConfig`) |
| `config.responseMimeType: 'application/json'` + `responseSchema` **or** `responseJsonSchema` | ✓ | both exist. `responseSchema` = OpenAPI 3.0 subset; `responseJsonSchema` = JSON Schema, "If set, `response_schema` must be omitted, but `response_mime_type` is required." Typings: "If `response_schema` doesn't process your schema correctly, try using `response_json_schema` instead." Never set both. | `dist/genai.d.ts` (`GenerateContentConfig`) |
| `response.text` is a property | ✓ | declared as a getter `get text(): string \| undefined;` so use `response.text` (it can be `undefined`, e.g. on a blocked response) | `dist/genai.d.ts`; README `console.log(response.text)` |
| Timeout | ✓ | `config.httpOptions.timeout` ("Timeout for the request in milliseconds") is **per attempt**. For a hard 15 s cap, `config.abortSignal: AbortSignal.timeout(15000)` also works. Either way the server may still bill the call ("AbortSignal is a client-only operation"). | `dist/genai.d.ts` (`HttpOptions`, `GenerateContentConfig.abortSignal`); `dist/node/index.mjs` `createAttemptSignal` |
| Retries | ✓ | Off unless `httpOptions.retryOptions` is set (defaults when set: 5 attempts, retry on 408/429/5xx). Leave unset. | `dist/genai.d.ts` (`HttpRetryOptions`); `dist/node/index.mjs` `apiCall` |
| 429 | ✓ | thrown as `ApiError` (`err.name === 'ApiError'`, `err.status === 429`, `err.message` = JSON of the error body). Timeout/abort → native `AbortError`. | `dist/genai.d.ts` (`class ApiError`); `dist/node/index.mjs` `throwErrorIfNotOK` |
| Free-tier limits | Not published per model | "Rate limits … can be viewed in Google AI Studio." RPD resets at midnight Pacific. No RPM/TPM/RPD table for Flash text models on the docs page; check AI Studio after creating the key. | https://aistudio.google.com/docs/rate-limits |
| `gemini-2.5-flash` | ⚠ deprecated | shutdown 2026-12-01, auto-routed to `gemini-3.5-flash-lite` | https://aistudio.google.com/docs/deprecations |
| Newer recommended Flash | ✓ | `gemini-3.8-flash` (Stable, 2026-09-02, no shutdown announced). Pricing page: "Our most intelligent Flash model"; free tier input/output "Free of charge". (The models page calls it "previous-generation", which contradicts the pricing page; it is still the newest stable Flash listed.) Alias `gemini-flash-latest` exists but moves; pin a version. | https://aistudio.google.com/docs/models, https://aistudio.google.com/docs/pricing, https://aistudio.google.com/docs/deprecations |

Note: `ai.google.dev/gemini-api/docs/*` URLs now redirect (301) to `aistudio.google.com/docs/*`.

### Minimal call matching SPEC (for reference, not code to paste blindly)

```js
import { GoogleGenAI, ApiError } from '@google/genai';
const ai = new GoogleGenAI({ apiKey: env.GEMINI_API_KEY });
const response = await ai.models.generateContent({
  model: env.GEMINI_MODEL,
  contents: prompt,
  config: {
    systemInstruction,
    responseMimeType: 'application/json',
    responseJsonSchema: jsonSchema,          // or responseSchema, never both
    abortSignal: AbortSignal.timeout(15000), // or httpOptions: { timeout: 15000 }
  },
});
const raw = response.text;                   // property, may be undefined
// catch: err instanceof ApiError && err.status === 429  -> unavailable / rate limited
//        err.name === 'AbortError'                      -> unavailable / timeout
```
