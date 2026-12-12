from collections import defaultdict, deque
import base64
import binascii
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import time
from typing import Literal
from urllib.parse import parse_qs, urlparse
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
from pydantic import BaseModel, Field

from storage import (
    accept_family_invitation,
    create_auth_session,
    create_community_report,
    create_family_invitation,
    create_user,
    delete_safety_event,
    engine,
    get_analytics,
    get_safety_event,
    get_user_by_id,
    get_user_credentials_by_email,
    get_user_for_session,
    linked_user_ids,
    list_community_reports,
    list_family_links,
    list_safety_events,
    record_safety_event,
    remove_family_link,
    revoke_auth_session,
    set_safety_event_read,
    update_family_invitation,
    update_user_profile,
    user_email_exists,
)
from website_scanner import SSRFBlockedError, scan_website

app = FastAPI(title="Rakshak API", version="2.0.0")
bearer_scheme = HTTPBearer(auto_error=False)
allowed_origins = list(dict.fromkeys([
    *(
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "").split(",")
        if origin.strip() and origin.strip() != "*"
    ),
    "http://localhost:5173",
    "https://rakshak-01.vercel.app",
]))
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    max_age=600,
)

# Sliding-window in-memory rate limiter keyed by (bucket, client_ip).
_RATE_BUCKETS: dict[tuple[str, str], deque[float]] = defaultdict(deque)
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMITS = {
    "/api/website/scan": (20, "website-scan"),
    "/api/auth/supabase": (30, "auth-exchange"),
    "/api/auth/register": (8, "auth-register"),
    "/api/auth/login": (12, "auth-login"),
    "/api/family/invitations": (30, "family-invite"),
}
DEFAULT_RATE_LIMIT = (120, "api-default")


def reset_rate_limits() -> None:
    _RATE_BUCKETS.clear()


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    if (
        request.method != "OPTIONS"
        and path.startswith("/api/")
        and path != "/api/health"
        and os.getenv("RAKSHAK_DISABLE_RATE_LIMIT", "") != "1"
    ):
        client_ip = request.client.host if request.client else "unknown"
        limit, bucket_name = RATE_LIMITS.get(path, DEFAULT_RATE_LIMIT)
        key = (bucket_name, client_ip)
        now = time.monotonic()
        window_start = now - RATE_LIMIT_WINDOW_SECONDS
        timestamps = _RATE_BUCKETS[key]
        while timestamps and timestamps[0] < window_start:
            timestamps.popleft()
        if len(timestamps) >= limit:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - timestamps[0])))
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please wait before trying again."},
                headers={"Retry-After": str(retry_after)},
            )
        timestamps.append(now)
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_error_without_submitted_values(request: Request, exc: RequestValidationError):
    # Pydantic's default error payload may echo invalid request values, including pasted content.
    errors = [
        {
            "loc": error.get("loc", []),
            "msg": error.get("msg", "Invalid value"),
            "type": error.get("type", "value_error"),
        }
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.middleware("http")
async def set_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    media_type: Literal["text", "url", "image"] = "text"
    allow_ai_analysis: bool = False


class WebsiteScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    authorized_to_test: bool = False


class UrlRequest(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    registrable_domain: str | None = Field(default=None, max_length=253)


class UpiRequest(BaseModel):
    value: str = Field(min_length=1, max_length=2000)
    recipient_name: str | None = Field(default=None, max_length=120)
    amount: float | None = Field(default=None, ge=0, le=10000000)
    recipient_familiar: bool | None = None


class ReportRequest(BaseModel):
    kind: Literal["upi", "phone", "url"]
    value: str = Field(min_length=2, max_length=500)


class SupabaseExchangeRequest(BaseModel):
    access_token: str = Field(min_length=20, max_length=10000)


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["Parent", "Guardian"]


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    role: Literal["Parent", "Guardian"]


class InviteRequest(BaseModel):
    name: str = Field(min_length=2, max_length=254)
    email: str | None = Field(default=None, min_length=3, max_length=254)


class AcceptInviteRequest(BaseModel):
    token: str = Field(min_length=16, max_length=200)


class AlertReadRequest(BaseModel):
    is_read: bool = True


class AlertRequest(BaseModel):
    title: str = Field(default="Family safety check-in", max_length=180)
    request_id: UUID | None = None


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    password_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), password_salt.encode(), 120000).hex()
    return digest, password_salt


def password_matches(password: str, password_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return secrets.compare_digest(candidate, password_hash)


def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> dict:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Sign in to access saved account data.")
    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    user = get_user_for_session(token_hash)
    if user is None:
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    return user


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    return email


async def send_family_invitation_email(recipient_email: str, recipient_name: str, inviter_name: str, token: str) -> str:
    """Send a one-time invitation through Resend when configured; never fail invite creation."""
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    sender = os.getenv("INVITATION_FROM_EMAIL", "").strip()
    if not api_key or not sender:
        return "manual_code"
    text_body = (
        f"Hello {recipient_name},\n\n"
        f"{inviter_name} invited you to connect on Rakshak Family Shield.\n"
        "Sign in to your Rakshak account, open Guardian / Family, and enter this one-time code:\n\n"
        f"{token}\n\n"
        "The code is addressed to this email and expires in 7 days. If you were not expecting this invitation, ignore this email."
    )
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Idempotency-Key": hashlib.sha256(token.encode()).hexdigest(),
                },
                json={
                    "from": sender,
                    "to": [recipient_email],
                    "subject": "Rakshak family shield invitation",
                    "text": text_body,
                },
            )
            response.raise_for_status()
        return "email_sent"
    except httpx.HTTPError:
        # Invitation remains valid; the UI will offer the code for secure manual sharing.
        return "email_failed"


def issue_session(user_id: str, expires_at: datetime | None = None) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    create_auth_session(token_hash, user_id, min(expires_at, now + timedelta(days=7)) if expires_at else now + timedelta(days=7))
    return token


def _supabase_access_token_expiry(access_token: str) -> datetime:
    """Read JWT expiry after Supabase has verified the token; never extend its lifetime."""
    try:
        payload_part = access_token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(payload_part + "=" * (-len(payload_part) % 4)))
        expiry = datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc)
        if expiry <= datetime.now(timezone.utc):
            raise ValueError("expired")
        return expiry
    except (IndexError, KeyError, TypeError, ValueError, binascii.Error, OverflowError):
        # Fail closed with a short API session when a verified token doesn't expose a
        # parseable standard JWT expiry, rather than granting the full seven days.
        return datetime.now(timezone.utc) + timedelta(minutes=15)


def _mask_upi_id(upi_id: str | None) -> str:
    if not upi_id or "@" not in upi_id:
        return "UPI payment request"
    local, handle = upi_id.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{handle}"[:120]


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_confusables(label: str) -> str:
    return (
        label.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def detect_scam(text: str, media_type: str) -> dict:
    sample = text.lower()
    red_flags: list[str] = []
    techniques: list[str] = []
    evidence: list[str] = []
    category = "No obvious scam indicators"
    score = 8

    def has_term(term: str) -> bool:
        phrase = r"\s+".join(re.escape(part) for part in term.split())
        return re.search(rf"(?<![a-z0-9]){phrase}(?![a-z0-9])", sample) is not None

    def has_any(*terms: str) -> bool:
        return any(has_term(term) for term in terms)

    authority = has_any(
        "police", "cbi", "crime branch", "customs officer", "court officer",
        "income tax", "ed officer", "narcotics bureau", "cyber cell",
    )
    arrest = has_any("arrest", "arresting", "digital arrest", "under investigation", "case against you")
    money_request = has_any("pay", "payment", "money", "transfer", "upi", "fine", "fee", "deposit", "send funds")
    urgency = has_any("urgent", "immediately", "within 24 hours", "today", "right now", "now", "act fast")
    link_match = re.search(r"(?:https?://|www\.|bit\.ly/|tinyurl\.com/|t\.co/)[^\s]+", sample)

    if authority and arrest:
        score += 45
        category = "Digital arrest impersonation"
        red_flags.extend(["Police or agency impersonation", "Threat of arrest"])
        techniques.extend(["Fear", "Authority pressure"])
        evidence.extend([term for term in ("police", "cbi", "arrest", "investigation") if has_term(term)])
        if has_any("video call", "stay on the call", "do not tell anyone", "stay alone", "isolate"):
            score += 14
            red_flags.append("Video-call intimidation or isolation")
            techniques.append("Isolation")
            evidence.extend([term for term in ("video call", "do not tell anyone", "stay alone") if has_term(term)])
    elif authority and money_request and urgency:
        score += 34
        category = "Authority impersonation with payment demand"
        red_flags.append("Authority impersonation with urgent payment pressure")
        techniques.extend(["Authority pressure", "Artificial urgency"])
        evidence.extend([term for term in ("police", "cbi", "income tax", "customs officer", "pay", "transfer") if has_term(term)])

    kyc = has_any("kyc", "know your customer") and has_any("expire", "update", "suspend", "block", "verify", "limited")
    if kyc:
        score += 28
        if category == "No obvious scam indicators":
            category = "Fake KYC or account-blocking message"
        red_flags.append("KYC or account-blocking pressure")
        techniques.append("Fear of losing account access")
        evidence.extend([term for term in ("kyc", "expire", "update", "suspend", "block") if has_term(term)])

    electricity = has_any("electricity", "electric bill", "power bill", "electricity bill") and has_any("disconnect", "disconnection", "cut off", "suspend")
    if electricity:
        score += 27
        if category == "No obvious scam indicators":
            category = "Fake electricity bill warning"
        red_flags.append("Threatened service disconnection")
        techniques.append("Urgency and fear")
        evidence.extend([term for term in ("electricity", "electric bill", "power bill", "disconnect", "disconnection") if has_term(term)])

    otp_request = has_any("otp", "one time password", "verification code") and has_any("share", "tell", "send", "enter", "provide", "reply", "read out")
    if otp_request:
        score += 34
        category = "OTP or credential theft attempt"
        red_flags.append("Request to disclose a one-time code")
        techniques.append("Credential harvesting")
        evidence.extend([term for term in ("otp", "one time password", "verification code", "share", "enter") if has_term(term)])

    credential_request = has_any("password", "upi pin", "atm pin", "card cvv", "banking details", "netbanking password") and has_any("share", "tell", "send", "enter", "provide", "reply", "confirm")
    if credential_request:
        score += 36
        category = "Credential theft attempt"
        red_flags.append("Request to disclose a password, PIN, or banking credential")
        techniques.append("Credential harvesting")
        evidence.extend([term for term in ("password", "upi pin", "atm pin", "card cvv", "banking details") if has_term(term)])

    if has_any("customer support", "customer care", "helpline", "support agent") and has_any("anydesk", "teamviewer", "quicksupport", "rustdesk", "screen share", "remote access", "refund", "install this app", "download apk"):
        score += 34
        category = "Fake customer-support scam"
        red_flags.append("Support impersonation with remote-access or refund pretext")
        techniques.append("Trust exploitation")
        evidence.extend([term for term in ("customer support", "customer care", "anydesk", "teamviewer", "screen share", "remote access", "refund", "download apk") if has_term(term)])

    refund_pressure = has_any("refund", "cashback", "reversal") and has_any("pay fee", "processing fee", "transfer", "send money", "scan qr", "scan this qr", "enter upi pin", "pay first")
    if refund_pressure:
        score += 34
        category = "Refund or payment reversal scam"
        red_flags.append("Refund claim paired with a payment or credential request")
        techniques.extend(["Reward bait", "Payment manipulation"])
        evidence.extend([term for term in ("refund", "cashback", "reversal", "processing fee", "transfer", "scan qr", "pay first") if has_term(term)])

    if has_any("lottery", "prize winner", "you have won", "claim your reward", "reward credited") and money_request:
        score += 30
        category = "Lottery or reward-fee scam"
        red_flags.append("Prize claim linked to a payment request")
        techniques.extend(["Reward bait", "Financial pressure"])
        evidence.extend([term for term in ("lottery", "prize winner", "you have won", "claim your reward") if has_term(term)])

    if has_any("job offer", "work from home", "joining fee", "registration fee", "earn per day", "data entry job") and has_any("fee", "deposit", "guaranteed", "pay", "payment"):
        score += 28
        if category == "No obvious scam indicators":
            category = "Upfront-fee job scam"
        red_flags.append("Job offer requests upfront payment")
        techniques.append("Opportunity pressure")
        evidence.extend([term for term in ("job offer", "work from home", "joining fee", "registration fee") if has_term(term)])

    if has_any("investment", "trading", "crypto", "stock tips", "returns") and has_any("guaranteed", "double your", "risk free", "daily profit", "assured returns"):
        score += 30
        if category == "No obvious scam indicators":
            category = "Guaranteed-return investment scam"
        red_flags.append("Investment return guarantee claim")
        techniques.append("Greed and certainty framing")
        evidence.extend([term for term in ("investment", "trading", "crypto", "guaranteed", "double your", "risk free") if has_term(term)])

    if has_any("bank account", "account", "debit card") and has_any("blocked", "blocking", "suspended", "frozen"):
        score += 24
        if category == "No obvious scam indicators":
            category = "Bank account blocking threat"
        red_flags.append("Threat of account suspension")
        techniques.append("Fear of loss")
        evidence.extend([term for term in ("bank account", "blocked", "blocking", "suspended", "frozen") if has_term(term)])

    if urgency and money_request:
        score += 18
        red_flags.append("Urgent payment or transfer pressure")
        techniques.append("Artificial urgency")
        evidence.extend([term for term in ("urgent", "immediately", "within 24 hours", "today", "right now", "now") if has_term(term)])
    elif urgency:
        score += 8
        red_flags.append("Urgency language")
        techniques.append("Artificial urgency")

    if link_match:
        score += 20
        red_flags.append("Unverified link included in the message")
        evidence.append(link_match.group(0)[:180])

    if not red_flags:
        level = "Safe"
        explanation = "No obvious scam indicators were found in this text. This screening is not a guarantee of safety."
    else:
        score = min(100, score)
        level = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
        # Avoid echoing submitted URLs or private message text into persisted summaries.
        safe_evidence = [item for item in evidence if not re.match(r"(?:https?://|www\.)", item, re.IGNORECASE)]
        if link_match:
            safe_evidence.append("an unverified link")
        evidence_text = ", ".join(dict.fromkeys(safe_evidence)) or "coercive or unusual wording"
        explanation = f"The message contains indicators such as {evidence_text}. These patterns can be used to pressure people into sharing information or sending money. This screening is not a guarantee."

    risk_tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    explanations = {
        "Police or agency impersonation": "Scammers may impersonate authorities to create fear. Verify through official channels.",
        "Threat of arrest": "An arrest threat is a coercion signal; do not transfer money under pressure.",
        "Video-call intimidation or isolation": "Secrecy or staying on a call can prevent you from asking someone you trust for help.",
        "Authority impersonation with urgent payment pressure": "Government and law enforcement agencies do not demand urgent transfers to settle cases.",
        "KYC or account-blocking pressure": "An unexpected account-blocking threat may be used to push you to a fake verification page.",
        "Threatened service disconnection": "Confirm any utility disconnection notice inside the provider's official app or contact channel.",
        "Request to disclose a one-time code": "Never share OTPs or verification codes with callers or message senders.",
        "Urgent payment or transfer pressure": "Urgency discourages independent checking. Pause before paying.",
        "Unverified link included in the message": "Rakshak did not open or check this link against a live threat feed.",
        "Job offer requests upfront payment": "Legitimate employers do not require registration or joining fees before onboarding.",
        "Investment return guarantee claim": "Promises of risk-free or guaranteed daily returns are a major investment fraud indicator.",
    }
    findings = []
    base_points = max(1, (score - 8) // max(1, len(set(red_flags))))
    for index, flag in enumerate(dict.fromkeys(red_flags)):
        severity = (
            "critical"
            if "one-time code" in flag.lower()
            else "high"
            if any(word in flag.lower() for word in ("arrest", "impersonation", "credential", "refund", "remote-access", "guaranteed"))
            else "medium"
        )
        findings.append({
            "code": f"message-indicator-{index + 1}",
            "title": flag,
            "explanation": explanations.get(flag, "This pattern can occur in scam attempts. Verify independently; it is not proof by itself."),
            "severity": severity,
            "points": base_points,
        })

    next_steps = ["Do not share OTPs, UPI PINs, passwords, or banking details.", "Verify the claim using an official contact method."]
    if level != "Safe":
        next_steps.insert(0, "Pause and show this message to a trusted family member.")
    if category == "Digital arrest impersonation":
        next_steps = [
            "End the call and do not stay isolated.",
            "Real authorities do not demand money through video calls.",
            "Verify through official channels.",
            "Report cyber financial fraud at 1930 or cybercrime.gov.in.",
        ]

    return {
        "risk_score": score,
        "risk_level": level,
        "risk_tier": risk_tier,
        "category": category,
        "explanation": explanation,
        "findings": findings,
        "red_flags": list(dict.fromkeys(red_flags)),
        "psychological_techniques": list(dict.fromkeys(techniques)),
        "evidence": list(dict.fromkeys(evidence)),
        "recommended_next_steps": next_steps,
        "target_summary": "Screenshot OCR text" if media_type == "image" else "Message text screen",
        "limitations": "Heuristic text screening only. Raw message text and images are not saved to history; Rakshak does not verify sender identity or open links.",
        "mode": "Explainable rules",
        "analysis_mode": "Explainable rule screen · no AI service configured",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


async def apply_optional_ai_layer(text: str, result: dict, allow_ai_analysis: bool = False) -> dict:
    """Use an explicitly configured OpenAI-compatible endpoint as a second opinion."""
    endpoint = os.getenv("AI_ANALYSIS_URL", "").strip()
    api_key = os.getenv("AI_ANALYSIS_API_KEY", "").strip()
    if not allow_ai_analysis or not endpoint or not api_key:
        return result
    prompt = (
        "Assess this suspicious-message screening result. Return JSON only with "
        "risk_adjustment (-15..20), confidence (0..1), findings (max 3 short objects "
        "with title, explanation, severity), and summary. Do not claim certainty.\n"
        f"Existing rule result: {json.dumps({k: result.get(k) for k in ('risk_score', 'risk_tier', 'category', 'findings')})}\n"
        f"Message: {text[:6000]}"
    )
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            response = await client.post(
                endpoint,
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": os.getenv("AI_ANALYSIS_MODEL", "small-safety-model"),
                    "messages": [
                        {"role": "system", "content": "You are a cautious scam-safety second opinion."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0,
                    "response_format": {"type": "json_object"},
                },
            )
            response.raise_for_status()
            payload = response.json()
        content = payload.get("choices", [{}])[0].get("message", {}).get("content", payload)
        parsed = json.loads(content) if isinstance(content, str) else content
        adjustment = max(-15, min(20, int(parsed.get("risk_adjustment", 0))))
        ai_findings = parsed.get("findings", []) if isinstance(parsed.get("findings", []), list) else []
        for index, finding in enumerate(ai_findings[:3]):
            if not isinstance(finding, dict) or not finding.get("title") or not finding.get("explanation"):
                continue
            result["findings"].append({
                "code": f"ai-indicator-{index + 1}",
                "title": str(finding["title"])[:180],
                "explanation": str(finding["explanation"])[:700],
                "severity": str(finding.get("severity", "medium"))[:20],
                "points": 0,
            })
        result["risk_score"] = max(0, min(100, int(result["risk_score"]) + adjustment))
        score = result["risk_score"]
        result["risk_level"] = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
        result["risk_tier"] = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
        result["analysis_mode"] = f"Hybrid screen · explainable rules + configured AI second opinion ({int(float(parsed.get('confidence', 0)) * 100)}% AI confidence)"
        result["ai_second_opinion"] = {
            "configured": True,
            "confidence": max(0, min(1, float(parsed.get("confidence", 0)))),
            "summary": str(parsed.get("summary", "AI second opinion added context; it is not a guarantee."))[:500],
        }
    except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError):
        result["ai_second_opinion"] = {
            "configured": True,
            "available": False,
            "summary": "The optional AI second opinion was unavailable; explainable rules were used.",
        }
    return result


async def _check_safe_browsing(url: str) -> dict | None:
    """Query Google Safe Browsing API v4 only when GOOGLE_SAFE_BROWSING_API_KEY is explicitly configured."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return None
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    body = {
        "client": {"clientId": "rakshak", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(endpoint, json=body)
            resp.raise_for_status()
            data = resp.json()
        matches = data.get("matches", [])
        return {
            "checked": True,
            "provider": "google_safe_browsing",
            "matches": [str(m.get("threatType", "THREAT")) for m in matches if isinstance(m, dict)],
            "lookup_at": datetime.now(timezone.utc).isoformat(),
        }
    except (httpx.HTTPError, ValueError):
        return {
            "checked": False,
            "provider": "google_safe_browsing_unavailable",
            "matches": [],
            "lookup_at": None,
        }


@app.post("/api/auth/supabase")
def exchange_supabase_session(payload: SupabaseExchangeRequest):
    """Exchange a verified Supabase access token for Rakshak API session scope."""
    supabase_url = os.getenv("SUPABASE_URL", "").rstrip("/")
    supabase_key = os.getenv("SUPABASE_ANON_KEY", "")
    if not supabase_url or not supabase_key:
        raise HTTPException(status_code=503, detail="Supabase session exchange is not configured on the API.")
    try:
        response = httpx.get(
            f"{supabase_url}/auth/v1/user",
            headers={"apikey": supabase_key, "Authorization": f"Bearer {payload.access_token}"},
            timeout=8,
        )
        response.raise_for_status()
        identity = response.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(status_code=401, detail="Supabase session is invalid or expired.")
    email = normalize_email(str(identity.get("email", "")))
    metadata = identity.get("user_metadata") or {}
    name = str(metadata.get("name") or email.split("@")[0])[:100]
    role = metadata.get("role") if metadata.get("role") in {"Parent", "Guardian"} else "Parent"
    identity_id = str(identity.get("id", "")).strip()
    if not identity_id:
        raise HTTPException(status_code=401, detail="Supabase returned an invalid account identity.")
    user_id = f"supabase-{identity_id}"
    user = get_user_by_id(user_id)
    if user is None:
        if user_email_exists(email):
            raise HTTPException(status_code=409, detail="This email is attached to a legacy account. Contact support to link it safely.")
        password_hash, salt = hash_password(secrets.token_urlsafe(32))
        user = create_user(email, name, role, password_hash, salt, user_id)
    safe_user = {key: user[key] for key in ("id", "name", "email", "role")}
    return {"token": issue_session(user["id"], _supabase_access_token_expiry(payload.access_token)), "user": safe_user}


@app.post("/api/auth/register")
def register_account(payload: RegisterRequest):
    """Create a Rakshak account without a third-party identity provider."""
    email = normalize_email(payload.email)
    name = payload.name.strip()
    if len(name) < 2:
        raise HTTPException(status_code=422, detail="Enter your full name (at least 2 characters).")
    if user_email_exists(email):
        raise HTTPException(status_code=409, detail="An account with this email already exists. Sign in instead.")
    password_hash, salt = hash_password(payload.password)
    try:
        user = create_user(email, name, payload.role, password_hash, salt, str(UUID(int=secrets.randbits(128))))
    except Exception as error:
        # Handle a concurrent registration racing the uniqueness check without
        # exposing database details or creating a partial account.
        if user_email_exists(email):
            raise HTTPException(status_code=409, detail="An account with this email already exists. Sign in instead.") from error
        raise
    safe_user = {key: user[key] for key in ("id", "name", "email", "role")}
    return {"token": issue_session(user["id"]), "user": safe_user}


@app.post("/api/auth/login")
def login_account(payload: LoginRequest):
    email = normalize_email(payload.email)
    account = get_user_credentials_by_email(email)
    # Keep the failure indistinguishable for unknown emails and incorrect passwords.
    if account is None or not password_matches(payload.password, account["password_hash"], account["password_salt"]):
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    user = {key: account[key] for key in ("id", "name", "email", "role")}
    return {"token": issue_session(user["id"]), "user": user}


@app.get("/api/me")
def get_me(user: dict = Depends(require_user)):
    return {"user": user}


@app.patch("/api/profile")
def update_profile(payload: ProfileUpdateRequest, user: dict = Depends(require_user)):
    cleaned_name = payload.name.strip()
    if len(cleaned_name) < 2:
        raise HTTPException(status_code=422, detail="Name must be at least 2 characters.")
    # Family role is established at registration and is used to validate invitations.
    # Changing it later can invalidate pending invitations or create asymmetric links.
    if payload.role != user.get("role"):
        raise HTTPException(status_code=409, detail="Family role cannot be changed after account creation.")
    updated = update_user_profile(user["id"], cleaned_name, user["role"])
    if updated is None:
        raise HTTPException(status_code=404, detail="User account not found.")
    return {"user": updated}


@app.post("/api/auth/logout")
def logout(user: dict = Depends(require_user), credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)):
    if credentials is not None:
        revoke_auth_session(hashlib.sha256(credentials.credentials.encode()).hexdigest())
    return {"status": "signed_out"}


@app.post("/api/family/invitations")
async def invite_family(payload: InviteRequest, user: dict = Depends(require_user)):
    token = secrets.token_urlsafe(24)
    email = normalize_email(payload.email or payload.name)
    if email == normalize_email(user["email"]):
        raise HTTPException(status_code=422, detail="You cannot invite your own account.")
    display_name = payload.name.strip() if payload.email else email.split("@")[0]
    invited_role = "Guardian" if user.get("role") == "Parent" else "Parent"
    try:
        invitation = create_family_invitation(
            user["id"], email, display_name, invited_role, hashlib.sha256(token.encode()).hexdigest()
        )
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error))
    delivery_status = await send_family_invitation_email(email, display_name, user["name"], token)
    response = {**invitation, "delivery_status": delivery_status}
    if delivery_status != "email_sent":
        response["invite_token"] = token
    return response


@app.post("/api/family/invitations/accept")
def accept_invite(payload: AcceptInviteRequest, user: dict = Depends(require_user)):
    link = accept_family_invitation(
        hashlib.sha256(payload.token.encode()).hexdigest(), user["id"], user["email"], user.get("role", "Parent")
    )
    if link is None:
        raise HTTPException(status_code=400, detail="This invitation is invalid, expired, or addressed to another account.")
    return link


@app.post("/api/family/invitations/reject")
def reject_invite(payload: AcceptInviteRequest, user: dict = Depends(require_user)):
    rejected = update_family_invitation(
        hashlib.sha256(payload.token.encode()).hexdigest(), user["email"], "Rejected"
    )
    if not rejected:
        raise HTTPException(status_code=404, detail="Invitation is invalid, expired, or addressed to another account.")
    return {"status": "Rejected"}


@app.delete("/api/family/{link_id}")
def delete_family(link_id: str, user: dict = Depends(require_user)):
    if not remove_family_link(link_id, user["id"]):
        raise HTTPException(status_code=404, detail="Family link not found or not authorized.")
    return {"status": "Removed"}


@app.get("/api/health")
def health():
    database_backend = "postgresql" if "postgresql" in str(engine.url) else "sqlite"
    return {
        "status": "ok",
        "history_storage": database_backend,
        "durable_storage": database_backend == "postgresql",
        "supabase_auth_configured": bool(os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_ANON_KEY")),
        "hybrid_ai_configured": bool(os.getenv("AI_ANALYSIS_URL") and os.getenv("AI_ANALYSIS_API_KEY")),
        "url_reputation_configured": bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")),
        "family_invitation_email_configured": bool(os.getenv("RESEND_API_KEY") and os.getenv("INVITATION_FROM_EMAIL")),
    }


def notify_family_for_high_risk(owner_id: str, source_id: str, event_kind: str, result: dict) -> None:
    if result.get("risk_score", 0) < 65:
        return
    safe_kind = {"message": "message", "url": "link", "payment": "payment", "website": "website"}.get(event_kind, "safety")
    alert_result = {
        "category": f"High-risk {safe_kind} check",
        "explanation": f"A linked family member’s {safe_kind} screen showed high-risk indicators. Contact them through a trusted channel.",
        "risk_score": result.get("risk_score", 0),
        "risk_level": result.get("risk_level", "Dangerous"),
        "risk_tier": result.get("risk_tier", "High"),
        "severity": "high",
        "target_summary": "Derived family safety alert",
        "findings": [],
        "recommended_next_steps": ["Contact your linked family member directly through a known phone number."],
        "limitations": "Derived alert summary only. Raw messages, URLs, and credentials are never shared.",
    }
    for recipient_id in linked_user_ids(owner_id):
        record_safety_event("alert", alert_result, recipient_id, f"{event_kind}-alert:{source_id}")


@app.post("/api/scans")
async def create_scan(payload: ScanRequest, user: dict = Depends(require_user)):
    result = detect_scam(payload.text, payload.media_type)
    result = await apply_optional_ai_layer(payload.text, result, payload.allow_ai_analysis)
    persist_result = {
        **result,
        "findings": [
            finding for finding in result.get("findings", []) if not str(finding.get("code", "")).startswith("ai-indicator-")
        ],
    }
    saved_event = record_safety_event("message", persist_result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "message", result)
    return {**result, "scan_id": saved_event["id"]}


@app.post("/api/website/scan")
async def website_scan(payload: WebsiteScanRequest, user: dict = Depends(require_user)):
    if not payload.authorized_to_test:
        raise HTTPException(
            status_code=400,
            detail="Confirm that you own this website or have explicit authorization before running a passive scan.",
        )
    try:
        result = await scan_website(payload.url)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    saved_event = record_safety_event("website", result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "website", result)
    return {**result, "scan_id": saved_event["id"]}


@app.post("/api/urls/check")
async def check_url(payload: UrlRequest, user: dict = Depends(require_user)):
    raw = payload.value.strip()
    candidate = raw if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.IGNORECASE) else f"https://{raw}"
    public_suffix_domain = (payload.registrable_domain or "").lower().rstrip(".")
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        parsed.port
        valid = parsed.scheme in {"http", "https"} and bool(host)
    except ValueError:
        parsed = urlparse("")
        host = ""
        valid = False

    findings = []

    def add(code: str, title: str, explanation: str, severity: str, points: int, evidence: str = ""):
        findings.append({
            "code": code,
            "title": title,
            "explanation": explanation,
            "severity": severity,
            "points": points,
            **({"evidence": evidence[:160]} if evidence else {}),
        })

    if not valid:
        add("invalid-url", "URL could not be parsed", "Enter a valid HTTP or HTTPS address. Do not follow malformed links.", "medium", 35, "malformed URL input")
    else:
        try:
            ipaddress.ip_address(host)
            add("ip-host", "IP address used as website host", "A numeric host hides the domain operator. This is suspicious context, not proof of malicious activity.", "high", 28, host)
        except ValueError:
            pass
        if host in {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy"}:
            add("shortener", "Link-shortening service", "The final destination is hidden behind a short link. Verify the destination independently before opening it.", "medium", 22, host)
        if "xn--" in host:
            add("punycode", "Encoded internationalized domain", "Encoded labels can make lookalike characters difficult to distinguish. Check the spelling through an official source.", "high", 25, host)
        if parsed.username or parsed.password:
            add("userinfo", "Text before the host may mislead", "This URL includes user information before the actual host, which can disguise the destination.", "high", 28, host)
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port and port not in {80, 443}:
            add("nonstandard-port", "Non-standard web port", "A non-standard port is uncommon for ordinary account pages; verify the destination before proceeding.", "medium", 12, f":{port}")

        brands = {
            "paytm": ("paytm.com",),
            "phonepe": ("phonepe.com",),
            "sbi": ("sbi.co.in", "onlinesbi.sbi"),
            "hdfc": ("hdfcbank.com",),
            "icici": ("icicibank.com",),
            "google": ("google.com", "google.co.in"),
            "npci": ("npci.org.in",),
            "axis": ("axisbank.com",),
            "kotak": ("kotak.com",),
            "uidai": ("uidai.gov.in",),
            "irctc": ("irctc.co.in",),
        }
        for brand, domains in brands.items():
            official = any(host == domain or host.endswith(f".{domain}") for domain in domains)
            if brand in host and not official:
                add(f"brand-lookalike-{brand}", "Brand name appears outside its official domain", f"The hostname contains {brand} but is not a known {brand} domain. Brand words do not prove affiliation.", "high", 25, host)

        # Lookalike / typosquatting check on the primary domain label and hyphenated parts.
        host_labels = [lbl for lbl in host.split(".") if lbl]
        primary_label = host_labels[-2] if len(host_labels) >= 2 else (host_labels[0] if host_labels else "")
        candidate_parts = [primary_label, *[part for part in primary_label.split("-") if len(part) >= 4]]
        target_tokens = ("paytm", "phonepe", "hdfcbank", "icicibank", "onlinesbi", "axisbank", "google", "amazon", "flipkart", "incometax")
        all_official_domains = {dom for doms in brands.values() for dom in doms} | {"amazon.in", "amazon.com", "flipkart.com", "incometax.gov.in"}
        if host not in all_official_domains and not any(host.endswith(f".{d}") for d in all_official_domains):
            found_typo = False
            for part in candidate_parts:
                norm_part = _normalize_confusables(part)
                for token in target_tokens:
                    if part != token and (_edit_distance(part, token) == 1 or (norm_part == token and part != token)):
                        add("typosquat-lookalike", "Potential lookalike or typosquatted domain", f"The domain label '{part}' closely resembles '{token}'. Verify spelling carefully via an official app.", "high", 28, host)
                        found_typo = True
                        break
                if found_typo:
                    break

        if public_suffix_domain and (host == public_suffix_domain or host.endswith("." + public_suffix_domain)):
            if public_suffix_domain != host:
                subdomain = host[: -(len(public_suffix_domain) + 1)]
                if any(brand in subdomain for brand in ("paytm", "phonepe", "sbi", "hdfc", "icici", "google", "upi")):
                    add("brand-in-subdomain", "Payment or service brand appears only in a subdomain", "The registered domain is the site owner; a familiar brand in a subdomain does not establish affiliation.", "high", 25, public_suffix_domain)

        if any(host.endswith(tld) for tld in (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click", ".loan", ".zip")):
            if any(word in candidate.lower() for word in ("login", "verify", "kyc", "bank", "upi", "refund", "account", "update")):
                add("suspicious-tld-lure", "High-risk TLD paired with account/payment keywords", "The domain uses a low-trust TLD alongside verification or payment keywords.", "medium", 18, host)

        if parsed.scheme == "http":
            add("no-https", "Connection does not use HTTPS", "This URL uses HTTP. HTTPS alone would not prove the site is legitimate.", "low", 10, "http")

        suspicious = [
            key
            for key in parse_qs(parsed.query).keys()
            if re.match(r"^(redirect|return|continue|next|url|target|token|otp|pin|password|passwd|secret)$", key, re.IGNORECASE)
        ]
        if suspicious:
            add("sensitive-url-params", "Sensitive or redirect-style query parameters", "These parameters can pass credentials or redirects. Never enter private information through an unsolicited link.", "medium", min(24, 12 + len(suspicious) * 3), ", ".join(suspicious))

    rep_info = await _check_safe_browsing(candidate) if valid else None
    if rep_info and rep_info.get("matches"):
        add("threat-feed-match", "Threat intelligence match reported", f"Configured reputation provider flagged threat type(s): {', '.join(rep_info['matches'])}.", "critical", 45, ", ".join(rep_info["matches"]))

    score = min(100, 5 + sum(item["points"] for item in findings))
    tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    level = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
    recommendation = (
        "Do not open or enter information on this address. Find the organization through its official app or a manually typed address."
        if tier in {"High", "Critical"}
        else "Confirm the full domain through a separate trusted channel before entering information."
        if tier == "Medium"
        else "No strong URL warning was found. This is not a guarantee of safety."
    )
    threat_checked = bool(rep_info and rep_info.get("checked"))
    reputation_provider = rep_info["provider"] if rep_info else "not_configured"
    analysis_mode = (
        "URL structure + configured Safe Browsing check"
        if threat_checked
        else "Offline URL structure check · no live threat feed configured"
    )
    limitations = (
        "Rakshak inspects URL structure and hostname patterns without opening the destination page."
        + (" Live reputation was checked with the configured provider." if threat_checked else " No live threat-intelligence feed is configured.")
    )

    result = {
        "risk_score": score,
        "risk_tier": tier,
        "risk_level": level,
        "category": "Suspicious URL indicators" if findings else "No obvious URL warning indicators",
        "findings": findings,
        "explanation": " ".join(item["explanation"] for item in findings) if findings else "No obvious URL warning indicators were found in this structural check.",
        "recommended_next_steps": [recommendation],
        "analysis_mode": analysis_mode,
        "limitations": limitations,
        "target_summary": f"Host: {host}" if host else "Malformed URL",
        "url": raw,
        "hostname": host or None,
        "registrable_domain": public_suffix_domain if valid and public_suffix_domain and (host == public_suffix_domain or host.endswith("." + public_suffix_domain)) else None,
        "certificate_checked": False,
        "threat_feed_checked": threat_checked,
        "reputation_provider": reputation_provider,
        "reputation_lookup_at": rep_info.get("lookup_at") if rep_info else None,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    saved_event = record_safety_event("url", result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "url", result)
    return {**result, "scan_id": saved_event["id"]}


@app.post("/api/upi/check")
def check_upi(payload: UpiRequest, user: dict = Depends(require_user)):
    value = payload.value.strip()
    parsed = urlparse(value)
    is_upi_uri = parsed.scheme.lower() == "upi"
    params = parse_qs(parsed.query) if is_upi_uri else {}
    upi_id = params.get("pa", [None])[0]
    name = params.get("pn", [None])[0] or payload.recipient_name
    amount = params.get("am", [None])[0]
    min_amount = params.get("mam", [None])[0]
    currency = params.get("cu", [None])[0]
    description = params.get("tn", [""])[0]
    extra_url = params.get("url", [""])[0]
    if "@" not in (upi_id or ""):
        upi_id = value if "@" in value and not is_upi_uri else None

    findings: list[dict] = []

    def add(code: str, title: str, explanation: str, severity: str, points: int, evidence: str = ""):
        findings.append({
            "code": code,
            "title": title,
            "explanation": explanation,
            "severity": severity,
            "points": points,
            **({"evidence": evidence[:140]} if evidence else {}),
        })

    if is_upi_uri and parsed.netloc.lower() not in {"pay", ""}:
        add("unexpected-upi-action", "Unexpected UPI URI action", "A standard UPI payment link uses `upi://pay`. Verify the request inside your official UPI app.", "medium", 18, parsed.netloc)

    for key in ("pa", "pn", "am", "cu", "tn"):
        if len(params.get(key, [])) > 1:
            add(f"duplicate-{key}", f"Duplicate {key} payment parameter", "Repeating a payment field can cause ambiguous app parsing. Do not approve without clarification.", "high", 24, key)

    suspicious_uri_keys = [
        key for key in params.keys() if re.match(r"^(url|redirect|return|token|otp|pin|password|secret)$", key, re.IGNORECASE)
    ]
    if suspicious_uri_keys:
        add("suspicious-upi-params", "Unexpected sensitive or redirect-style URI fields", "Standard UPI payment links do not require redirect URLs or credential fields.", "high", 24, ", ".join(suspicious_uri_keys))

    if currency and currency.upper() != "INR":
        add("unexpected-currency", "Non-INR currency parameter", "UPI payments normally specify INR. Verify currency and amount carefully.", "medium", 16, currency[:12])

    try:
        amount_value = float(amount) if amount is not None else payload.amount
    except ValueError:
        amount_value = payload.amount
        add("invalid-amount", "Amount could not be parsed from the payment URI", "Confirm the exact numeric payment amount inside your trusted UPI app.", "medium", 18)

    if amount_value is not None and (not math.isfinite(amount_value) or amount_value <= 0):
        amount_value = None
        add("non-positive-amount", "Payment amount must be a positive finite number", "Zero, negative, or non-finite payment amounts are invalid.", "medium", 16)

    if min_amount is not None and amount_value is not None:
        try:
            mam_val = float(min_amount)
            if mam_val > amount_value:
                add("mam-exceeds-am", "Minimum amount exceeds stated amount", "The URI specifies a minimum amount (`mam`) higher than `am`.", "high", 22)
        except ValueError:
            add("invalid-mam", "Malformed minimum amount parameter", "The URI contains a malformed `mam` parameter.", "medium", 14)

    if not upi_id:
        add("missing-vpa", "UPI recipient could not be identified", "Enter a valid UPI ID (`name@bank`) or payment URI. Rakshak cannot verify bank ownership.", "medium", 15)
    elif not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,254}@[a-zA-Z][a-zA-Z0-9]{1,62}", upi_id):
        add("invalid-vpa-format", "UPI ID format looks unusual", "This handle does not follow standard VPA character rules. Even valid syntax does not verify recipient identity.", "medium", 22)

    if payload.recipient_familiar is False:
        add("unfamiliar-recipient", "Recipient is marked as unfamiliar", "Always verify unfamiliar recipients via a separate trusted contact before paying.", "medium", 18)

    if amount_value is not None and amount_value >= 100000:
        add("very-large-amount", "Very large payment amount: verify independently", "Large transfers merit a voice or in-person confirmation with the recipient.", "medium", 30, f"INR {amount_value:g}")
    elif amount_value is not None and amount_value >= 25000:
        add("large-amount", "Large payment amount: review carefully", "Review recipient name and purpose carefully before approving.", "low", 20, f"INR {amount_value:g}")

    payment_context = f"{value} {description} {extra_url}".lower()
    if any(word in payment_context for word in ["otp", "upi pin", "password", "pin", "cvv"]):
        add("credential-in-upi", "Credential-related wording in payment request", "Receiving money or completing a UPI request never requires sharing an OTP or entering your PIN on a link.", "critical", 36)

    if any(word in payment_context for word in ["refund", "lottery", "police", "reward", "verify", "electricity", "reconnect", "disconnect", "cashback"]):
        add("scam-pretext", "Payment context contains common scam pretexts", "Refund, reward, utility-disconnection, and police pretexts are frequently used to trick victims into authorizing outgoing payments.", "high", 28)

    if any(word in payment_context for word in ["urgent", "immediately", "right now", "today"]) and any(word in payment_context for word in ["pay", "transfer", "send", "fee"]):
        add("urgent-payment-pressure", "Urgent payment pressure in the payment description", "Artificial urgency discourages verification. Pause before sending funds.", "medium", 18)

    unique_findings = list({f["code"]: f for f in findings}.values())
    score = min(100, 8 + sum(item["points"] for item in unique_findings))
    level = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
    risk_tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    red_flags = [item["title"] for item in unique_findings]
    next_steps = [
        "Confirm the recipient name and exact UPI ID inside your trusted payment app.",
        "Never share UPI PINs, OTPs, or banking passwords.",
        "Remember: you never need to enter a UPI PIN or scan a QR code to RECEIVE money.",
    ]

    result = {
        "recipient_name": name,
        "upi_id": upi_id,
        "amount": f"{amount_value:g}" if amount_value is not None else None,
        "recipient_familiar": payload.recipient_familiar,
        "risk_score": score,
        "risk_level": level,
        "risk_tier": risk_tier,
        "category": "UPI request indicators" if unique_findings else "No obvious UPI warning indicators",
        "findings": unique_findings,
        "explanation": (
            "Suspicious indicators were detected in the payment structure or context. Confirm independently before paying; this is not proof of fraud."
            if unique_findings
            else "No obvious structural warning was found. Rakshak cannot verify that a recipient is legitimate or freeze a real UPI transaction."
        ),
        "red_flags": red_flags,
        "next_steps": next_steps,
        "recommended_next_steps": next_steps,
        "target_summary": _mask_upi_id(upi_id),
        "limitations": "Structural and contextual UPI screen only. Rakshak does not verify bank ownership, NPCI merchant status, or live reputation, and cannot block payments.",
        "analysis_mode": "Backend rule-based screen · no bank verification",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    saved_event = record_safety_event("payment", result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "payment", result)
    return {**result, "scan_id": saved_event["id"]}


@app.get("/api/history")
def get_history(limit: int = 100, user: dict = Depends(require_user)):
    return {"events": list_safety_events(user["id"], limit)}


@app.get("/api/history/{event_id}")
def get_history_item(event_id: str, user: dict = Depends(require_user)):
    event = get_safety_event(event_id, user["id"])
    if event is None:
        raise HTTPException(status_code=404, detail="Report not found in this account.")
    return {"event": event}


@app.get("/api/family")
def get_family(user: dict = Depends(require_user)):
    return {"members": list_family_links(user["id"])}


@app.get("/api/alerts")
def get_alerts(user: dict = Depends(require_user)):
    events = list_safety_events(user["id"], 100)
    return {"alerts": [event for event in events if event["event_type"] == "alert"]}


@app.patch("/api/alerts/{event_id}/read")
def update_alert_read_state(event_id: str, payload: AlertReadRequest, user: dict = Depends(require_user)):
    if not set_safety_event_read(event_id, user["id"], payload.is_read):
        raise HTTPException(status_code=404, detail="Alert not found in this account.")
    return {"id": event_id, "is_read": payload.is_read}


@app.delete("/api/history/{event_id}")
def delete_history_event(event_id: str, user: dict = Depends(require_user)):
    if not delete_safety_event(event_id, user["id"]):
        raise HTTPException(status_code=404, detail="History item not found in this account.")
    return {"id": event_id, "deleted": True}


@app.post("/api/alerts")
def create_alert(payload: AlertRequest, user: dict = Depends(require_user)):
    requested_title = payload.title
    safe_titles = {
        "Family safety check-in": "A family member requested a safety check-in.",
        "Digital arrest safety check requested": "A family member requested help reviewing a possible authority-threat scam.",
        "High-risk safety check": "A linked family member had a high-risk safety screen. Contact them through a trusted channel.",
    }
    safe_title = requested_title if requested_title in safe_titles else "Family safety check-in"
    alert = {
        "title": safe_title,
        "detail": safe_titles[safe_title],
        "severity": "high" if safe_title != "Family safety check-in" else "medium",
    }
    alert_result = {
        "category": alert["title"],
        "explanation": alert["detail"],
        "risk_score": 0,
        "risk_level": "Safe",
        "risk_tier": "Low",
        "severity": alert["severity"],
        "target_summary": "Family check-in alert",
        "findings": [],
        "recommended_next_steps": ["Verify with your family member via a trusted phone call."],
        "limitations": "Derived alert summary only. No raw message, URL, or credential data is included.",
    }
    request_id = "manual-alert:" + (str(payload.request_id) if payload.request_id else secrets.token_urlsafe(24))
    recipients = linked_user_ids(user["id"])
    for recipient_id in recipients:
        record_safety_event("alert", alert_result, recipient_id, request_id)
    return {"created_at": datetime.now(timezone.utc).isoformat(), "recipients": len(recipients), **alert}


@app.get("/api/reports")
def get_reports(user: dict = Depends(require_user)):
    return {"reports": list_community_reports(user["id"])}


@app.post("/api/reports")
def create_report(payload: ReportRequest, user: dict = Depends(require_user)):
    return create_community_report(user["id"], payload.kind, payload.value)


@app.get("/api/analytics")
def analytics(user: dict = Depends(require_user)):
    return {
        **get_analytics(user["id"]),
        "scans": list_safety_events(user["id"], 20),
        "reports": len(list_community_reports(user["id"])),
    }
