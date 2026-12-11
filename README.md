# Rakshak – Family Cyber Safety Shield

Repository: `VaishnaviDeshmukh-01/rakshak-01`.

A hackathon-ready family cybersecurity demo for scam-message analysis, UPI payment screening, digital-arrest guidance, community warnings, and guardian alerts.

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

Open `http://localhost:5173`.

## Manual hosting

The React frontend can be hosted on Vercel. The FastAPI backend must be hosted separately on a Python service such as Render; Vercel's static frontend deployment does not run this backend process.

### 1. Host the API on Render

1. Push this project to a GitHub repository.
2. In Render, choose **New + → Blueprint**, connect the repository, and approve the `render.yaml` service.
3. Set `CORS_ORIGINS` to the final Vercel origin, for example `https://rakshak-family.vercel.app` (no trailing slash).
4. Deploy and wait for the service URL, for example `https://rakshak-api.onrender.com`.
5. Test `https://YOUR-API.onrender.com/api/health` and confirm it returns `status: ok`.

### 2. Host the frontend on Vercel

1. In Vercel, choose **Add New → Project**, import the same GitHub repository, and select the project root.
2. Keep the framework preset as **Vite**. Build command: `npm run build`. Output directory: `dist`.
3. Add the environment variable `VITE_API_URL` with the backend origin only, e.g. `https://rakshak-api.onrender.com` (no `/api` suffix).
4. Deploy. The included `vercel.json` sends app routes back through `index.html` so direct navigation works.
5. If Vercel assigns a different production domain, add that exact origin to Render's `CORS_ORIGINS` and redeploy the API.

### Demo limitations before public use

The current API stores accounts, sessions, alerts, reports, and scans in process memory. They reset when the service restarts and are not protected by durable database access controls. Use the deployment for a demo only until persistent storage, verified session authorization, rate limiting, and production secrets are configured. Do not enter real credentials or sensitive financial information.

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

When `VITE_API_URL` is unset, the frontend uses a transparent local rule-based screening demo and stores demo activity in this browser's local storage. This lets the guided message → payment pause → guardian alert scenario run without an API. That activity does not sync across devices.

Setting `VITE_API_URL` enables calls to the FastAPI service, but the service currently keeps users, sessions, alerts, reports, and scans in process memory. They reset when the service restarts and are not protected by production authentication or database access controls. Gemini and Supabase are not integrated in the current code; adding their keys will not enable those services. Do not enter real credentials or sensitive financial information.

Rakshak provides screening and educational guidance. It does not guarantee scam detection, verify a UPI recipient, intercept or freeze real payments, or provide forensic deepfake verification.
