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

Open `http://localhost:5173`. Account creation and login use Supabase Auth; the FastAPI API validates Supabase access tokens and issues short-lived API sessions for family links and saved activity. The API does not provide a second password registration/login flow.

### Enable real authentication

1. Create a Supabase project and enable Email/password under **Authentication → Providers**.
2. Keep email confirmation enabled for production and configure Supabase confirmation/password-reset redirects to the Vercel origin. Disable confirmation only in a non-production test project.
3. In Vercel, set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` to the Supabase project URL and public publishable (or legacy anon) key. Also set `VITE_API_URL` to the deployed FastAPI origin.
4. In Render, set `SUPABASE_URL` and `SUPABASE_ANON_KEY` to the same project URL and publishable/anon key, plus `CORS_ORIGINS=https://rakshak-01.vercel.app`. Never use a Supabase secret/service-role key here. Optional: set `GOOGLE_SAFE_BROWSING_API_KEY` for live URL reputation lookups, `AI_ANALYSIS_URL` + `AI_ANALYSIS_API_KEY` for per-scan opt-in AI second opinions, and `RESEND_API_KEY` + `INVITATION_FROM_EMAIL` for family invitation email. Verify the sender domain with Resend before production use.
5. Apply `migrations/001_rakshak_schema.sql` when provisioning PostgreSQL tables. The migration adds report fields and indexes; it intentionally does not enable `auth.uid()` RLS because these tables are accessed through FastAPI's separate authenticated session. Do not grant browser clients direct access to these tables. Redeploy both services. Sign-up stores the selected Parent/Guardian role in Supabase metadata, then exchanges the verified Supabase session for a Rakshak API session so account history and family links remain scoped.

The Supabase anon key is public and is used only for Supabase Auth. Never put a Supabase service-role key in Vercel or frontend variables. Application records are accessed through the FastAPI API, not directly from the browser.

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
3. Add `VITE_API_URL`, `VITE_SUPABASE_URL`, and `VITE_SUPABASE_ANON_KEY` as production environment variables. `VITE_API_URL` is the backend origin only, e.g. `https://rakshak-api.onrender.com` (no `/api` suffix).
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

When `VITE_API_URL` is unset, the frontend uses a transparent local rule-based screening demo and stores demo activity in this browser's local storage. Password strength auditing always runs 100% locally in browser memory and never transmits passwords. The Phishing URL Detector inspects URL structure without opening links and queries Google Safe Browsing only when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.

Setting `VITE_API_URL` enables the FastAPI service, including the SSRF-protected passive Website Security Scanner (`/api/website/scan`), token-authenticated account-scoped history & exportable reports, family links, in-process sliding-window rate limiting, and alerts. Setting the Supabase variables enables email/password authentication; the API verifies the Supabase session through the Supabase Auth user endpoint before issuing its own scoped session, bounded by the verified provider token expiry and bound to the provider's immutable user ID. AI analysis is opt-in per scan and only runs when its provider is configured. Family invite email requires the optional Resend settings above; push notifications are not configured.

The frontend manifest supports installation and a text/URL share target on compatible browsers. Shared content is intercepted by the service worker and passed to the scanner in a URL fragment, not a server query string; it is held temporarily in browser session storage until the scanner opens. The app does not open shared links. No offline scan cache or push-notification service worker is provided.

Rakshak provides screening and educational guidance. It does not guarantee scam detection, verify a UPI recipient, intercept or freeze real payments, or provide forensic deepfake verification.
