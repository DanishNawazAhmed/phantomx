# Phase 7 — Personal mailbox integration (Module L) + Page 11

Approved by the owner on 2026-12-16. Coordinator: Rex (the only committer). Phase 6 is pushed (`fbf9a20`).
The approved design is already in the Phase 1 docs; this file fixes the split and the details left open.

- Schemas: `docs/phase1/architecture-and-contracts.md` §3.7 MailboxConnection, §3.8 TriagedMessage, §3.9 OAuthState
- API: same file §4.8 (Mailbox), rate limits §4 ("mailbox sync 10")
- Flow: `docs/HANDOFF.md` §8.2
- Threat model: `docs/phase1/threat-model.md` T06 (IDOR → 404), T12 (credential leakage, AAD, keyVersion), T16 (IMAP SSRF), T20 (OAuth state), T25 (sync overload), R2 (Testing-mode 7-day tokens)

## 1. Ownership

| Area | Owner | Files |
|---|---|---|
| Crypto util, models, connectors, triage, routes, controller, validators, mocked tests | **Alan** | `backend/src/services/mailbox/{crypto,gmailConnector,imapConnector,hostGuard,triage}.js`, `backend/src/models/{MailboxConnection,TriagedMessage,OAuthState}.js`, `backend/src/controllers/mailboxController.js`, `backend/src/routes/mailbox.js`, `backend/src/validators/mailbox.js`, `backend/tests/**/mailbox*` |
| Minimal shared backend edits (flag each in your report) | **Alan** | mount in `routes/index.js`; limiters in `middleware/rateLimiters.js`; `investigationsController.js` DELETE also sets `linkedInvestigationId: null` on the user's TriagedMessages; `.env.example` comments only if needed |
| Page 11 Mailbox Scanner + its tests | **Gemini** | `frontend/src/pages/MailboxScanner.jsx` (replace the placeholder), optional `frontend/src/components/mailbox/*`, `frontend/tests/pages/MailboxScanner.test.jsx` |
| Route `/mailbox`, nav entry, `api.*` mailbox methods | **Rex** (done) | `App.jsx`, `Layout.jsx`, `services/api.js` |

No new npm packages (`googleapis` and `imapflow` are already installed). No commits by anyone but Rex. Don't touch `C:\Users\danis\Projects\loghawk`. Never put real credentials, tokens or real mailbox content in files, tests or messages. Automated tests use mocks only and never hit a live inbox.

## 2. Backend details (Alan)

**Configuration**
- `getEnv().features.gmailOAuth` and `features.mailboxEncryption` already exist (`config/env.js`).
- `GET /mailbox/status` always answers `200 { configured: { gmail: features.gmailOAuth, imap: features.mailboxEncryption }, connection }`.
- Every other mailbox route answers `503 { error: { code: 'UNCONFIGURED' } }` when its feature is off. Startup must never crash.

**Crypto (`crypto.js`)**
- AES-256-GCM with a random 12-byte IV and a 16-byte auth tag. Key = `MAILBOX_ENCRYPTION_KEY` (64 hex).
- AAD = `${userId}:${connectionId}`. Store `{ iv, authTag, ciphertext, keyVersion: 1 }`.
- Decrypt failure throws a typed error, which turns into connection status `error`, never a 500 with details.
- `encryptedCredentials` uses `select: false` plus a toJSON transform that removes it. No mailbox response contains credentials, tokens or app passwords.

**Gmail (`gmailConnector.js`)**
- Scope is exactly `https://www.googleapis.com/auth/gmail.readonly`; use `access_type=offline` and `prompt=consent`.
- `state` = 32 random bytes (base64url). Store only its SHA-256 in OAuthState `{ userId, stateHash, expiresAt }` (TTL 10 min).
- The callback finds the user through `state` only (no Bearer). The state is single use: find-and-delete it atomically.
- Get the mailbox address from `users.getProfile`.
- Callback redirects:
  - success: `302 ${FRONTEND_URL}/mailbox?connected=gmail`
  - failure: `302 ${FRONTEND_URL}/mailbox?error=<code>` with code ∈ `access_denied | invalid_state | exchange_failed | unconfigured`
  - Never put tokens or Google error text in the URL.
- Sync:
  - `messages.list({ userId: 'me', labelIds: [folder], maxResults: limit })` with folder `INBOX` or `SPAM`.
  - Then `messages.get` with `format: 'minimal'` to read `sizeEstimate`. Skip anything over `MAX_EML_BYTES` before downloading.
  - Then `messages.get` with `format: 'raw'` and `Buffer.from(raw, 'base64url')`.
- Concurrency 5.
- On `invalid_grant`: set status `reconnect_required` and answer `409 RECONNECT_REQUIRED`.
- Disconnect revokes the token best-effort (a failed revoke still deletes locally).

**IMAP (`imapConnector.js`, `hostGuard.js`)**
- `imapflow` with `secure: true` and port **993 only**. TLS verification stays on. Connect/greeting timeout is 10 s.
- `hostGuard`:
  - Resolve DNS and reject private, reserved, loopback, link-local, CGNAT and metadata addresses for IPv4 and IPv6 (same list as AbuseIPDB plus `::1`, `fc00::/7`, `fe80::/10`).
  - **Connect to the resolved IP** with `servername: host` for SNI, so DNS rebinding can't swap the address after the check.
  - Reject IP literals that fall in those ranges.
- `connect` does a test login first, then saves the encrypted `{ username, appPassword }`. Error messages are generic ("Could not sign in to the IMAP server") and never include server banners.
- SPAM folder: the mailbox with special-use `\Junk`. If none exists, answer `400 { error: { code: 'FOLDER_NOT_FOUND' } }`.
- `externalMessageId` = `${uidValidity}:${uid}`. Skip messages whose `size` is over `MAX_EML_BYTES` before fetching `source`.

**Triage (`triage.js`), Stage 1**
- Run `parseEmail`, the auth analysis and the rules, and compute the local score with the existing scoring engine using rules + auth only (no TI, no AI).
- **Zero calls** to TI providers or Gemini. Add a test that spies on the TI/AI modules and on `fetch`.
- Upsert on `{ userId, folder, externalMessageId }` (re-sync is idempotent and keeps `linkedInvestigationId`). Don't store the raw message.
- Oversized or unparseable messages are stored with `skippedReason: 'too_large' | 'parse_failed'`, `localRiskScore: null`, and no detections.

**TriagedMessage DTO** (list and sync items):
```
{ id, externalMessageId, folder, sender: { name, address }, subject, receivedAt,
  authSummary: { spf, dkim, dmarc }, localRiskScore, localRiskLevel,
  localDetections: [{ ruleId, name, severity }], skippedReason, linkedInvestigationId, syncedAt }
```
- No userId, connectionId or credentials.
- `GET /mailbox/messages` sorts by `localRiskScore` desc (nulls last), then `receivedAt` desc. Query is strict: `folder?`, `page`, `limit ≤ 50`.

**Stage 2: `POST /mailbox/messages/:externalId/investigate`**
- Body `{ folder, externalLookupConsent: boolean }`, strict.
- The TriagedMessage must belong to the user (else 404).
- Re-fetch the raw message and run `runInvestigation({ input: rawBuffer, consent, settings: user.settings, source: 'mailbox', maxBytes })`.
- Link `linkedInvestigationId` and answer `201 { investigation: InvestigationDTO }`.
- If it's already linked and the investigation still exists, answer `200 { investigation }` without re-running.
- Uses the existing `investigate` limiter.

**Rate limits**
- `mailboxSync` 10 is already defined.
- `imap/connect`: 10 per 15 min per user.
- `gmail/auth-url`: 20 per 15 min.

**Other**
- DELETE `/mailbox` deletes the connection, the user's TriagedMessages and OAuthStates, then answers `204`.
- Log connect, disconnect, sync counts and failures with userId and request id only. Never log tokens, passwords, `code`, `state` or raw content.
- **Tests (mocked `googleapis` and `imapflow`):**
  - crypto round-trip, tamper (auth tag) and wrong-AAD cases
  - auth-url scope
  - callback with missing, expired, reused or unknown state → `?error=invalid_state`
  - token never in any response
  - Gmail raw ingestion
  - IMAP raw ingestion
  - `invalid_grant` → 409 + `reconnect_required`
  - SSRF: `127.0.0.1`, `169.254.169.254`, `10.x`, `::1`, a hostname resolving to private, and port 25 → 400
  - oversized message skipped
  - sync makes zero TI/Gemini/fetch calls
  - idempotent re-sync
  - IDOR → 404 on messages/investigate
  - unconfigured → 503 and status 200
  - delete cascade
  - investigation delete unlinks the triage row

## 2b. Gmail confirm step (security review H1, added 2026-12-16)

**Threat:** "reverse" account linking (connect-CSRF). An attacker creates an auth URL on their own account and sends it to a victim. Today the callback trusts only `state`, so the victim's Gmail token would land on the attacker's user. Fix: the callback no longer finalises.

**Callback**
- It validates the state as before and exchanges the code (with **PKCE S256**; keep the verifier in the OAuthState row).
- It reads the profile address, then stores an encrypted **PendingGmailGrant**:
  - `{ userId (from the state row), pendingIdHash: sha256(pendingId), emailAddress, encryptedCredentials, expiresAt: now+10min }`
  - `pendingId` = 32 random bytes (base64url); TTL index.
  - Encrypt with AAD `pending:${userId}:${rowId}`.
- It redirects `302 ${FRONTEND_URL}/mailbox#pending=<pendingId>`. Use a **fragment**, so the id never reaches server or platform logs or a Referer. Errors keep `?error=<code>`.

**Endpoints** (all Bearer, strict body `{ pendingId: string ≤ 64 }`, `gmailAuthUrl` limiter, 503 when Gmail is unconfigured):
- `POST /mailbox/gmail/pending`
  - Success: `200 { emailAddress, expiresAt }`.
  - The row must exist, not be expired, and have `userId === req.user.id`.
  - Otherwise: `404 NOT_FOUND`. On a userId mismatch, delete the row and best-effort revoke the token. Never reveal that it exists.
- `POST /mailbox/gmail/confirm`
  - Same checks, done atomically (`findOneAndDelete`).
  - Then decrypt, re-encrypt under the connection AAD and `upsertConnection` (reconnect rules from §2 apply).
  - Success: `200 { connection }` (connection DTO, no credentials).
- `POST /mailbox/gmail/discard`
  - Deletes the row if it is the caller's, and best-effort revokes. Always answers `204`.
- DELETE `/mailbox` also deletes the caller's pending grants.

**Required tests**
- callback creates **no** MailboxConnection
- the fragment holds the id and the query holds nothing
- preview and confirm with another user's Bearer → 404, row gone, revoke called
- expired → 404
- confirm is single use
- discard
- PKCE `code_challenge_method=S256` is in the auth URL and the verifier is sent on exchange
- no token in any body

**Frontend** (api.js methods already added: `previewGmailGrant`, `confirmGmailGrant`, `discardGmailGrant`):
- On load, read `location.hash` for `pending=`, then remove the hash right away with `replace`.
- Call preview and show a confirm card: "Connect Gmail **<address>** to your PhantomX account (<signed-in email>)?" with Connect and Cancel buttons.
- Connect calls confirm, then shows the connected state. Cancel calls discard.
- A 404 shows "This Gmail sign-in link is not valid for your account or has expired. Start again with Connect Gmail." (generic).
- If the user isn't signed in, the existing login redirect applies and the grant expires. No pendingId is stored anywhere (no localStorage or sessionStorage).

## 2c. Review fixes (Ghost M1, M2, L1–L5), as built by Alan

- **Sync response** is now `{ synced, failed, items }`.
  - `failed` = Gmail messages that could not be fetched (logged). If every message fails, the answer is `502 MAILBOX_UNAVAILABLE`.
  - IMAP `failed` is always 0, because an IMAP fetch error fails the whole sync with 502.
- **Memory:** triage runs inside the fetch loop (at most CONCURRENCY raw buffers in memory), with a 25 MiB per-sync byte budget.
  - Messages over the budget get the new `skippedReason: 'deferred'`. Deep Investigate still works on them.
- **IMAP size:** list and re-fetch use `source: { maxLength: maxBytes + 1 }`. List → `too_large`; re-fetch → `413`.
- **hostGuard:**
  - IPv6 allows only `2000::/3` minus blocks (now also `::/96`, `::ffff:0:0:0/96`, `3fff::/20`, `2001::/23`, `64:ff9b:1::/48`).
  - IPv4 additionally blocks `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `198.18/15`, `198.51.100/24`, `203.0.113/24`.
- **Reconnect:** for IMAP, "same mailbox" = the normalised host plus the exact old username; any difference clears the triage rows.
  - A first-connect E11000 is retried once. A callback failure → `302 ?error=exchange_failed` (and the token is revoked).
- **IMAP Authentication-Results (T23):** the top-most AR header is trusted only if its authserv-id's registrable domain matches the IMAP host's; otherwise auth is `unknown`.
- **Callback success** now redirects to `/mailbox#pending=<id>` (§2b) instead of `?connected=gmail`.
- `pending`, `confirm` and `discard` share the `gmailAuthUrl` limiter (20 per 15 min).
- **Re-check follow-ups:**
  - N1: mismatch, expiry, discard and a failed callback only delete the pending grant (no Google revoke) when a saved Gmail connection has the same address. Google's revoke may drop the whole app grant. `DELETE /mailbox` always revokes.
  - N2: if confirm fails after consuming the row, the grant is revoked (with N1's skip) and the answer is a generic `502 MAILBOX_UNAVAILABLE`.
  - I1: failed raw fetches refund the byte budget.
  - I2: Gmail workers stop after the first fatal error.

## 3. Frontend details (Gemini): Page 11 Mailbox Scanner

Use only the `api` methods already added in `services/api.js`:
- `mailboxStatus`
- `gmailAuthUrl`
- `connectImap({ host, port: 993, username, appPassword })`
- `disconnectMailbox`
- `syncMailbox({ folder, limit })`
- `listTriaged({ folder, page, limit })`
- `investigateTriaged(externalId, { folder, externalLookupConsent })`

UI kit: `components/ui.jsx`; helpers: `lib/format.js`. Don't edit shared files.

**States**
- **Unconfigured**: say which server settings are missing (names only, e.g. "GOOGLE_CLIENT_ID… not set on the server"). No inputs for keys.
- **Not connected**:
  - "Connect Gmail (read-only)" button: get `{ url }`, check it starts with `https://accounts.google.com/`, then `window.location.assign(url)`.
  - IMAP form: host, username, app password (`type=password`, `autoComplete="off"`), and port shown as fixed 993. Validate on the client.
  - Clear the app password from state after submit, whether it succeeds or fails. Never log it.
  - Show server errors as plain text.
- **Connected**: provider, address, status badge, last synced, and Disconnect (ConfirmButton).
- **`reconnect_required`**: a notice plus a Reconnect action.

**On load**
- Read `?connected=gmail` / `?error=<code>`, show a friendly notice (map the 4 codes), then remove the params (`replace`).

**Sync**
- Folder selector (Inbox / Spam), limit (10/20/50, default 20) and a "Sync" button.
- Errors: 409 shows the reconnect state, 429 shows the usual copy, 503 shows the unconfigured state.

**Privacy notice (always visible)**
"Sync reads your mailbox read-only and runs only PhantomX's local checks. Nothing is sent to VirusTotal, URLhaus, AbuseIPDB or Google Gemini unless you click Deep Investigate with external lookups allowed. Raw messages are not stored."

**Triage queue**
- Sorted by local risk (as returned). Columns:
  - Sender: name plus the address passed through `defangText`
  - Subject: as text
  - Auth badges: SPF/DKIM/DMARC with `authTone`
  - Local risk: RiskBadge, or "Skipped (too large / could not parse)"
  - Detection count
  - Received
  - Action
- Action: **Deep Investigate**, or **Open investigation** (router Link) when linked. Skipped rows have no action.
- No `<a href>` to anything from the email. Show loading, empty ("No messages synced yet") and error states, with pagination.

**Deep Investigate**
- An inline confirm panel with the consent Toggle, which defaults to `user.settings.externalLookupDefault` and uses `CONSENT_COPY` exported from `pages/Analyze.jsx`.
- On success, navigate to `/investigations/:id`.

**Tests** (`tests/pages/MailboxScanner.test.jsx`, with `tests/helpers.jsx`):
- unconfigured
- Gmail connect URL check (a non-Google URL is refused)
- IMAP validation, with the password cleared afterwards
- connected + disconnect
- sync + list rendering with defanged sender
- 409 → reconnect
- skipped row has no action
- Deep Investigate sends consent and navigates
- `?error=invalid_state` notice

## 4. Done means
- Each owner: their tests pass; `npm test --prefix backend` (Alan) and `npm test --prefix frontend` + `npm run build --prefix frontend` (Gemini) pass.
- The report lists changed files and anything not done.
- Then: Rex integrates and runs a live smoke test with the dev server (unconfigured path plus mocked flows), and Alan's security review closes the phase.
- A live Gmail test happens only after the owner adds a Google OAuth client through the OpenBot vault.
