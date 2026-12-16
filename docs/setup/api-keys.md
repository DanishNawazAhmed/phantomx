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

1. Run this twice in a terminal (it prints 64 random hex characters each time):
   ```
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
2. Use the first output for `JWT_SECRET` (signs login tokens) and the second for `MAILBOX_ENCRYPTION_KEY` (encrypts saved mailbox credentials; must be exactly 64 hex characters).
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

## 7. Gmail OAuth (later phase) → `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`

Coming in a later phase. Leave these empty for now; PhantomX works without them.

---

## 8. Check your local `.env`

Your finished `backend/.env` should have these names (values are yours):

```
NODE_ENV=development
PORT=5000
MONGODB_URI=mongodb+srv://…/phantomx?…
JWT_SECRET=<64 hex chars>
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
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GOOGLE_REDIRECT_URI=http://localhost:5000/api/mailbox/gmail/callback
MAILBOX_ENCRYPTION_KEY=<64 hex chars>
```

Start the backend (`npm run dev` in `backend/`). It stops with an error if `MONGODB_URI` or `JWT_SECRET` is missing; the optional keys just switch their feature off. The Settings & System Health page shows which integrations are configured (it never shows the keys themselves).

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

   The four `TI_*` budget numbers are not secrets. They cap how many threat-intel requests the whole app makes per day so you stay inside the free tiers; the defaults are fine, and you can leave them out on Vercel.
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
