# Setting up PhantomX keys and secrets

This guide gets every value PhantomX needs, for free, and shows where each one goes. Plan about 45 minutes. You only do it once.

**Two places hold the values:**

| Where | File / screen | Used for |
|---|---|---|
| Your computer | `backend/.env` (copy of `backend/.env.example`) | running PhantomX locally |
| Vercel | Project → Settings → Environment Variables | the live, deployed app |

> **Golden rules**
> - Never paste a key or password into a chat, an issue, a screenshot, or a commit message.
> - Never commit `backend/.env`. It is in `.gitignore`; keep it that way. Only `.env.example` (with empty values) goes to GitHub.
> - If a key ever leaks, delete it on the provider's site and create a new one. Rotating is free and takes a minute.

Before you start:

1. Install **Node.js 22 or newer** (the Gemini SDK needs it). Check with `node --version`.
2. In a terminal, from the repo root:
   ```
   cd backend
   cp .env.example .env
   ```
   (In Windows PowerShell use `Copy-Item .env.example .env`.)
3. Open `backend/.env` in your editor. You will fill it in as you go.

---

## 1. MongoDB Atlas (database) → `MONGODB_URI`

The free **M0** cluster is plenty for a portfolio project.

1. Go to https://www.mongodb.com/cloud/atlas/register and sign up (Google sign-in is fine).
2. Create a project, e.g. `PhantomX`.
3. Click **Create** (cluster) → choose **M0 / Free**. Pick a cloud provider and a region close to you (and close to your Vercel region if you can). Name it, e.g. `phantomx`. Click **Create Deployment**.
4. **Create a database user** (Atlas asks for this right away, or go to **Security → Database Access → Add New Database User**):
   - Authentication: **Password**.
   - Username: e.g. `phantomx-app`.
   - Click **Autogenerate Secure Password** and save it in your password manager. Avoid typing your own password with `@ : / ? # %` in it; those break connection strings.
   - Role: **Read and write to any database** is fine for now.
5. **Network access** (who may connect): **Security → Network Access → Add IP Address**.
   - For local work: **Add Current IP Address**.
   - For Vercel: add `0.0.0.0/0` (**Allow Access from Anywhere**). Vercel's servers don't have fixed IP addresses, so Atlas can't allow "just Vercel".
   - **The trade-off:** `0.0.0.0/0` means the database accepts connection *attempts* from the whole internet. The username and password are then the only lock. That's acceptable for a free portfolio app **if** the password is long and random (step 4), the user only has the access it needs, and the connection string never leaves `.env` / Vercel. Never store real customer data in this setup.
6. Get the connection string: **Database → Connect → Drivers → Node.js**. Copy the string that looks like
   ```
   mongodb+srv://phantomx-app:<db_password>@phantomx.xxxxx.mongodb.net/?retryWrites=true&w=majority&appName=phantomx
   ```
7. Edit it:
   - Replace `<db_password>` with the password from step 4.
   - Add the database name `phantomx` after `.net/`, so it reads `…mongodb.net/phantomx?retryWrites=…`.
8. Put it in `backend/.env`:
   ```
   MONGODB_URI=mongodb+srv://phantomx-app:YOUR_PASSWORD@phantomx.xxxxx.mongodb.net/phantomx?retryWrites=true&w=majority
   ```

## 2. Secrets you generate yourself → `JWT_SECRET`, `MAILBOX_ENCRYPTION_KEY`

These are random strings only your server knows. No website needed.

1. `JWT_SECRET` (signs login tokens) must be a **generated random secret**. Run this in a terminal and use the output:
   ```
   node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"
   ```
   The backend refuses to start if `JWT_SECRET` is missing, shorter than 32 characters, looks like a placeholder (for example contains "change me", "replace me", "placeholder", "example", "your secret" or `<…>`, or is the old sample value) or is too predictable (too few different characters, one short piece repeated, too little randomness). On Vercel or with `NODE_ENV=production` it is stricter still: it also refuses guessable words (secret, test, password, jwt, qwerty) and 6 or more sequential, keyboard or identical characters in a row (like `abcdef`, `123456`, `asdfgh`, `aaaaaa`). So **always use the command above**; don't type a secret by hand. The error message repeats the command. `.env.example` leaves it empty on purpose.
2. `MAILBOX_ENCRYPTION_KEY` (encrypts saved mailbox credentials) must be exactly 64 hex characters. Run this and use the output:
   ```
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
3. Generate a **different pair for Vercel** (production) than for your laptop.
4. Good to know:
   - Changing `JWT_SECRET` later logs everyone out. Harmless.
   - Changing `MAILBOX_ENCRYPTION_KEY` later makes already-saved mailbox connections unreadable; users would have to reconnect. Pick it once and keep it.

## 3. Google Gemini (AI analysis) → `GEMINI_API_KEY`, `GEMINI_MODEL`

1. You must be 18 or older to use the Gemini API.
2. Go to https://aistudio.google.com/apikey and sign in with a Google account.
3. Click **Create API key** and follow the dialog (AI Studio creates a Google Cloud project for you if needed). Copy the key.
4. In `backend/.env`:
   ```
   GEMINI_API_KEY=your-key
   GEMINI_MODEL=gemini-3.8-flash
   ```
   `gemini-3.8-flash` is already the default in `.env.example`. Don't use the old `gemini-2.5-flash`: Google shut it down on 2026-12-01; see `docs/phase4/provider-api-notes.md`. Your exact free-tier limits are shown in AI Studio, not on the docs site.
5. **Privacy note:** on the free tier Google may use what you send to improve its products, and human reviewers may read it. Only analyse test or sample emails, never someone's real private mail, while on the free tier.

## 4. VirusTotal → `VT_API_KEY`

1. Go to https://www.virustotal.com/ and click **Sign up**. Confirm your email.
2. Sign in, click your profile picture (top right) → **API key**. Copy the key.
3. In `backend/.env`: `VT_API_KEY=your-key`
4. Free limits: **4 requests per minute, 500 per day**. Commercial use is not allowed on the free key. PhantomX already caps itself at 4 VirusTotal lookups per investigation, so run investigations at least a minute apart when testing.

## 5. URLhaus / abuse.ch → `URLHAUS_API_KEY`

URLhaus now requires a free **Auth-Key**.

1. Go to https://auth.abuse.ch/ (the abuse.ch Authentication Portal).
2. Sign in with GitHub, Google, LinkedIn, X, or an emailed sign-in link.
3. Fill in your profile and click **Save profile**.
4. In the **Optional** section, create an **Auth-Key**. Copy it.
5. In `backend/.env`: `URLHAUS_API_KEY=your-key`
6. Free under "fair use"; heavy or commercial use needs a paid plan.

## 6. AbuseIPDB → `ABUSEIPDB_API_KEY`

1. Go to https://www.abuseipdb.com/register, choose the free (Individual) plan, and confirm your email.
2. Sign in → **User Account** → **API** tab → **Create Key**. Name it `phantomx` and copy it.
3. In `backend/.env`: `ABUSEIPDB_API_KEY=your-key`
4. Free limit: **1,000 IP checks per day**, non-commercial personal projects only.

## 7. Gmail OAuth (optional) → `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`

Gmail connect is built (read-only). Without these keys PhantomX still works; the Gmail button just shows "not configured". IMAP connect needs only `MAILBOX_ENCRYPTION_KEY`.

1. Go to https://console.cloud.google.com/, create a project (for example `phantomx`) and enable the **Gmail API**.
2. **OAuth consent screen**: user type **External**, publishing status **Testing**. Add your own Google account under **Test users**.
3. Add the single scope `https://www.googleapis.com/auth/gmail.readonly`.
4. **Credentials → Create credentials → OAuth client ID**, type **Web application**. Add the authorised redirect URI(s):
   - Local: `http://localhost:5000/api/mailbox/gmail/callback`
   - Live: `https://<your-app>.vercel.app/api/mailbox/gmail/callback` (the demo uses `https://phantomx-neon.vercel.app/api/mailbox/gmail/callback`)
5. Copy the client ID and secret. Locally, put them in `backend/.env` with `GOOGLE_REDIRECT_URI` set to the local URI. On Vercel, add them under **Project → Settings → Environment Variables** with the live URI, then redeploy.
6. Testing mode limits: refresh tokens expire after **7 days** (PhantomX then shows "reconnect required") and at most 100 test users. Publishing needs Google verification and a security assessment because `gmail.readonly` is a restricted scope.

---

## 8. Check your local `.env`

Your finished `backend/.env` should have these names (values are yours):

```
NODE_ENV=development
PORT=5000
MONGODB_URI=mongodb+srv://…/phantomx?…
JWT_SECRET=<output of the randomBytes(48) command>
JWT_EXPIRES_IN=2h
CORS_ORIGIN=http://localhost:5173
FRONTEND_URL=http://localhost:5173
MAX_EML_BYTES=5242880
GEMINI_API_KEY=<key>
GEMINI_MODEL=gemini-3.8-flash
VT_API_KEY=<key>
URLHAUS_API_KEY=<key>
ABUSEIPDB_API_KEY=<key>
TI_DAILY_BUDGET_VIRUSTOTAL=400
TI_DAILY_BUDGET_ABUSEIPDB=900
TI_DAILY_BUDGET_URLHAUS=5000
TI_USER_DAILY_PROVIDER_CALLS=100
PROCESSING_STALE_MINUTES=5
DEBUG_ERRORS=
TRUST_PROXY=
RATE_LIMIT_STORE=
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://localhost:5000/api/mailbox/gmail/callback
MAILBOX_ENCRYPTION_KEY=<64 hex chars>
```

What the newer settings do (all optional; leave them empty to get the default):

| Name | Allowed values | Default | What it does |
|---|---|---|---|
| `TI_DAILY_BUDGET_*`, `TI_USER_DAILY_PROVIDER_CALLS` | whole numbers 0–1,000,000 | 400 / 900 / 5000 / 100 | Daily threat-intel caps (whole app per provider, and per user across manual lookups and the user's own investigations). Read in `backend/src/config/env.js`; an invalid value falls back to the default. |
| `PROCESSING_STALE_MINUTES` | whole number 2–1440 | `5` | An investigation still "processing" after this many minutes is marked failed (reason `timeout`) the next time its owner opens the list, an investigation or the dashboard. |
| `DEBUG_ERRORS` | `true` (also `1`, `yes`, `on`) or empty | off | Local debugging only: adds the stack trace to unexpected 500 errors. Ignored on Vercel and when `NODE_ENV=production`. |
| `TRUST_PROXY` | `false` or a whole number 1–10 | `1` on Vercel, otherwise `false` | How many proxies sit in front of the backend, so rate limits see the real client address. Leave empty locally and on Vercel; set `1` if you host behind any other single proxy. On Vercel, `false` is ignored (it becomes `1` and a warning is logged at startup). |
| `RATE_LIMIT_STORE` | `mongo` or `memory` | `mongo` | Where rate-limit counters live. `memory` is for local tests only; it is ignored on Vercel and with `NODE_ENV=production`, which always use `mongo`. |

Start the backend (`npm run dev` in `backend/`). It stops with an error if `MONGODB_URI` is missing or `JWT_SECRET` is missing or weak (step 2.1); the optional keys just switch their feature off. The Settings & System Health page shows which integrations are configured (it never shows the keys themselves).

## 9. Add the values to Vercel (production)

1. Open https://vercel.com → your PhantomX project → **Settings** → **Environment Variables**.
2. For each variable: type the **Key** (exact name from the list above), paste the **Value**, tick **Production** (and **Preview** if you use preview deployments), click **Save**.
3. Use these production values where they differ from local:

   | Key | Production value |
   |---|---|
   | `NODE_ENV` | `production` |
   | `MAX_EML_BYTES` | `4194304` (4 MB; Vercel's request body limit is 4.5 MB) |
   | `CORS_ORIGIN` | your live frontend URL, e.g. `https://phantomx.vercel.app` (no trailing slash) |
   | `FRONTEND_URL` | same live frontend URL |
   | `JWT_SECRET`, `MAILBOX_ENCRYPTION_KEY` | the **production** pair from step 2.3 |
   | `GEMINI_MODEL` | `gemini-3.8-flash` |

   The four `TI_*` budget numbers are not secrets. They cap how many threat-intel requests the app makes per day so you stay inside the free tiers; the defaults are fine, and you can leave them out on Vercel. Leave `PROCESSING_STALE_MINUTES`, `TRUST_PROXY` and `RATE_LIMIT_STORE` out too (the Vercel defaults are right), and never set `DEBUG_ERRORS` there (it is ignored anyway).
   Skip `PORT` (Vercel sets it) and leave the `GOOGLE_*` values for the later phase.
4. Under **Settings → Build and Deployment** (older UI: **General**) set **Node.js Version** to **22.x or newer**.
5. Environment variable changes apply to **new** deployments only: go to **Deployments**, open the latest one, click **⋯ → Redeploy**.
6. Mark sensitive values as **Sensitive** if Vercel offers it, so they can't be viewed again in the dashboard.

## If something goes wrong

| Symptom | Likely cause |
|---|---|
| `MongoServerError: bad auth` | wrong password in `MONGODB_URI`, or special characters in it |
| Connection timeout to Atlas | your IP (or `0.0.0.0/0` for Vercel) is not in Network Access |
| TI shows `unconfigured` | that key is empty in `.env` / Vercel, or you didn't redeploy |
| TI shows `rate_limited` | free quota hit (VirusTotal: wait a minute; AbuseIPDB: next day) |
| AI shows `unavailable` | Gemini key wrong, quota hit, or timeout; the investigation still completes without AI |
