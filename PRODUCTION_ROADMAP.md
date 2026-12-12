# Rakshak production roadmap

Rakshak runs as a Vite/React frontend with a FastAPI service. This roadmap records implemented behavior and remaining production work; it does not imply that external hosting credentials are configured or that the live deployment has been end-to-end verified.

## Implemented in the current repository

- Authentication supports Supabase email/password when configured, or native Rakshak email/password accounts otherwise. Native accounts use backend-managed password verifiers and API sessions; email verification and password recovery still require an external email/auth provider and are not implemented for native accounts.
- Authenticated family invitations use one-time codes, email matching, role checks, seven-day expiry, rejection, revocation, and connected-member removal. Codes must be shared privately; email delivery is not configured.
- High-risk screens generate derived alerts for the initiating account and connected family accounts. Alert inbox data is persisted and the UI polls for updates; push notifications are not configured.
- Message OCR uses Tesseract.js in the browser. Scan history stores derived indicators; it does not retain the image or original text. Exact matched URLs are not included in the persisted explanation.
- URL screening is structural only and never opens a submitted address. No live reputation provider is configured.
- UPI screening is contextual only. There is no bank/recipient verification or live community-reputation feed.

## Highest-impact first sprint

1. **Image OCR and analysis**
   - Upload JPG/PNG/WEBP screenshots up to 10 MB from `/scanner`.
   - Run Tesseract.js in the browser and show OCR confidence.
   - Send only extracted text to `/api/scans` when the authenticated API is enabled; the image itself is never uploaded or persisted.
   - Reuse the existing explainable message engine and preserve the extracted text only in the textarea, not in history.
2. **Hybrid detection contract**
   - Deterministic rules remain the baseline and remain responsible for matched language, scores, findings, and next steps.
   - An optional OpenAI-compatible service is called only when `AI_ANALYSIS_URL` and `AI_ANALYSIS_API_KEY` are explicitly configured.
   - AI output is bounded to a small second-opinion adjustment and up to three findings. Timeouts, malformed output, and provider errors fall back to the rules result.
   - UI always labels the analysis mode and retains the disclaimer that a screening result is not proof.
3. **Real family links and alert fan-out**
   - Authenticated parents create one-time invitation codes for a guardian email.
   - The guardian creates/signs into an account and accepts the code; the link is stored in the database and is visible to both accounts.
   - An alert is written as a derived `safety_events` record for the sender and every connected account. Raw message, URL, and image data are not included.
   - Web push/FCM is the next increment; the current contract provides a reliable cross-device inbox before adding a push provider.

## Architecture

```text
Browser (React/Vite web app)
  ├─ text / URL / UPI input
  ├─ screenshot -> Tesseract.js (local OCR) -> extracted text
  ├─ local explainable rules (offline fallback)
  └─ authenticated API calls
       |
       v
FastAPI service
  ├─ deterministic risk engine (always available)
  ├─ optional AI second opinion (explicit endpoint/key only)
  ├─ auth sessions and family-link authorization
  ├─ account-scoped history and alert fan-out
  └─ SQLite locally / PostgreSQL for hosted deployment (SQLite is rejected in production)
       |
       └─ future: FCM/Web Push worker; optional WhatsApp/Telegram adapter
```

## Database schema

Existing tables remain compatible. The first sprint adds `family_links`; alerts are stored as derived `safety_events` so history and family inboxes share the same privacy boundary.

```text
user_accounts
  id PK, email UNIQUE, name, role, password_hash, password_salt, created_at

auth_sessions
  token_hash PK, user_id FK -> user_accounts.id, expires_at, created_at

family_links
  id PK, owner_id FK -> user_accounts.id, member_id FK -> user_accounts.id NULL,
  invited_email, invited_name, role, status, invite_token_hash UNIQUE,
  created_at, accepted_at, expires_at

safety_events
  id PK, owner_id FK-like account scope, event_type, title, risk_score,
  risk_level, risk_tier, severity, is_read, source_event_id,
  findings_json, explanation, created_at

community_reports
  id PK, owner_id, kind, value, count, created_at
```

`family_links.status` is `Pending` or `Connected`. Only connected links participate in alert fan-out. `safety_events` deliberately contains derived findings and explanations, not original message text, complete URLs, VPAs, OTPs, PINs, or uploaded images.

## Migration path

1. Deploy this sprint with `DATABASE_URL` pointing to the existing SQLite file; SQLAlchemy creates `family_links` without deleting existing account/history data.
2. For hosted use, migrate to managed PostgreSQL, configure exact `CORS_ORIGINS`, HTTPS, backups, rate limits, and secret storage.
3. Keep the clearly limited local demo available when production account services are unavailable. It cannot access protected account routes or claim cross-device delivery.
4. Add a background notification worker using the alert ID and recipient account IDs. The worker must not receive raw scan content.
5. Add verified email/phone OTP or magic-link auth, session rotation, device management, abuse controls, and an audit log before broad public launch.

## Later production phases

- **Phase 2:** Verified email delivery for invitations, FCM/Web Push subscriptions, notification preferences, guardian acknowledgement, Hindi UI for scanner/alerts/emergency flows, and PWA/share-target implementation and installation testing.
- **Phase 3:** URL reputation provider with cache and explicit provider provenance; never imply that a live lookup is available when it is not.
- **Phase 4:** calibrated AI evaluation set for Indian scam patterns, red-team testing, rate limits, observability, model/version logging, and human review of high-impact copy.

## Trust requirements

Rakshak is a screening aid, not a guarantee, payment blocker, bank verifier, or law-enforcement service. Every AI or rules result must retain the matched indicators, explain why they matter, state what was not checked, and recommend independent verification.
