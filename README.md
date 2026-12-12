# Rakshak – Cybersecurity & Family Protection Platform

Repository: `VaishnaviDeshmukh-01/rakshak-01`.

A full-stack cybersecurity and family protection SaaS platform featuring an SSRF-protected Website Security Scanner, Scam Message & OCR Scanner, Phishing URL Detector, UPI Safety Checker, 100% local Password Strength Checker, Digital Arrest Safety Mode, Threat Indicator Log, Cyber Academy, and Family Guardian Alerts.

## Run locally

Frontend:

```powershell
npm install
npm run dev
```

Backend:

```powershell
py -m pip install -r requirements.txt
py -m uvicorn backend:app --reload --host 127.0.0.1 --port 8000
```

Open `http://localhost:5173`. If Supabase variables are configured, the frontend uses Supabase Auth and exchanges its verified session with FastAPI. If they are omitted, the existing FastAPI service provides email/password registration and login using the application database. Both paths use API sessions for family links and saved activity.

### Enable authentication

1. Deploy the FastAPI service with a durable managed PostgreSQL `DATABASE_URL`, and set `CORS_ORIGINS=https://rakshak-01.vercel.app` (plus any local development origins).
2. Set Vercel `VITE_API_URL` to the deployed FastAPI origin, without a `/api` suffix. This is required for either authentication path.
3. **Rakshak-managed accounts (no Supabase):** leave `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` unset. The API handles email/password signup and login and stores salted password verifiers and expiring sessions in PostgreSQL. If the API is unavailable, signup/login can fall back to an on-device profile; it only works in that browser and does not sync family links, alerts, or account history. This local fallback is not a secure account system, does not verify email, and has no recovery if browser storage is cleared. The API mode also does not currently send email verification or password reset messages.
4. **Optional Supabase Auth:** set Vercel `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` to the project URL and public publishable/legacy anon key; set matching `SUPABASE_URL` and `SUPABASE_ANON_KEY` on Render. Configure email/password and confirmation redirects in Supabase. Never use a Supabase secret/service-role key in the frontend.
5. Apply `migrations/001_rakshak_schema.sql` when provisioning PostgreSQL tables. It intentionally does not enable browser-side `auth.uid()` RLS because tables are accessed through FastAPI's authenticated session. Do not grant browser clients direct access. Optional services: `GOOGLE_SAFE_BROWSING_API_KEY`, `AI_ANALYSIS_URL` + `AI_ANALYSIS_API_KEY`, and `RESEND_API_KEY` + `INVITATION_FROM_EMAIL` (verify the sender domain first).

The Supabase publishable/anon key is public and used only for Supabase Auth. Never put a Supabase secret/service-role key in Vercel or frontend variables. Application records are accessed through FastAPI, not directly from the browser.

## Manual hosting

The React frontend can be hosted on Vercel. The FastAPI backend must be hosted separately on a Python service such as Render; Vercel's static frontend deployment does not run this backend process.

### 1. Host the API on Render

1. Push this project to a GitHub repository.
2. In Render, choose **New + → Blueprint**, connect the repository, and approve the `render.yaml` service.
3. Set `CORS_ORIGINS` to the final Vercel origin, for example `https://rakshak-01.vercel.app` (no trailing slash).
4. Deploy and wait for the service URL, for example `https://rakshak-api.onrender.com`.
5. Test `https://YOUR-API.onrender.com/api/health` and confirm it returns `status: ok`.
6. For durable hosted data, create a managed PostgreSQL database and set the API's `DATABASE_URL` to its private connection URL. The default SQLite file is suitable for local development; free web-service filesystems may be ephemeral.

### 2. Host the frontend on Vercel

1. In Vercel, choose **Add New → Project**, import the same GitHub repository, and select the project root.
2. Keep the framework preset as **Vite**. Build command: `npm run build`. Output directory: `dist`.
3. Add `VITE_API_URL` as a production environment variable. It is the backend origin only, e.g. `https://rakshak-api.onrender.com` (no `/api` suffix). Add the two `VITE_SUPABASE_*` variables only if using Supabase Auth.
4. Deploy. The included `vercel.json` sends app routes back through `index.html` so direct navigation works.
5. If Vercel assigns a different production domain, add that exact origin to Render's `CORS_ORIGINS` and redeploy the API.

### Demo limitations before public use

The API persists account profiles, hashed expiring API sessions, derived scan summaries, family links, alerts, and private per-account indicator reports in SQLite locally or PostgreSQL when configured. Raw message text and submitted URLs are not intentionally stored in scan history. Community indicator reports are private to the submitting account; there is no shared public threat feed. Family invitations require authenticated accounts and one-time codes. When Resend is configured, codes are emailed to the invited address; otherwise, or if delivery fails, the inviter receives the code for manual sharing.

For a public production service, use managed PostgreSQL with backups, configure HTTPS and exact CORS origins, use a distributed rate limiter for multiple backend instances, and review account recovery and session controls. Do not enter OTPs, UPI PINs, passwords, or other banking credentials. Do not treat the scores as confirmation that a transaction or website is malicious or safe.

## Test

```powershell
npm run build
py -m pytest -q
```

## Demo scenarios

- Digital arrest: choose the Digital arrest demo in the Scam Scanner or open Digital Arrest Safety Mode.
- Electricity bill: choose the Electricity bill demo in the Scam Scanner.
- Normal Kirana payment: choose Normal kirana payment in UPI Safety.

## External services

When the API is unavailable, the frontend can create an on-device access profile and stores screening activity in this browser's local storage. This fallback is device-only and is not a secure identity service; it cannot provide family sync or recovery if browser storage is cleared. Password strength auditing always runs locally in browser memory. The Phishing URL Detector inspects URL structure without opening links and queries Google Safe Browsing only when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.

Setting `VITE_API_URL` enables the FastAPI service, including native email/password account endpoints (unless Supabase Auth variables are present), the SSRF-protected passive Website Security Scanner, account-scoped history, family links, rate limiting, and alerts. Native accounts currently lack email verification and password recovery; Supabase Auth provides those flows when configured. AI analysis is opt-in per scan and only runs when its provider is configured. Family invitation email requires the optional Resend settings above; push notifications are not configured.

The frontend manifest supports installation and a text/URL share target on compatible browsers. Shared content is intercepted by the service worker and passed to the scanner in a URL fragment, not a server query string; it is held temporarily in browser session storage until the scanner opens. The app does not open shared links. No offline scan cache or push-notification service worker is provided.

Rakshak provides screening and educational guidance. It does not guarantee scam detection, verify a UPI recipient, intercept or freeze real payments, or provide forensic deepfake verification.
