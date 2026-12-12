from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
from typing import Literal
from urllib.parse import parse_qs, urlparse
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import httpx

from storage import accept_family_invitation, create_auth_session, create_community_report, create_family_invitation, create_user, delete_safety_event, engine, get_analytics, get_user_by_id, get_user_for_session, linked_user_ids, list_community_reports, list_family_links, list_safety_events, record_safety_event, remove_family_link, revoke_auth_session, set_safety_event_read, update_family_invitation, user_email_exists

app = FastAPI(title="Rakshak API", version="1.0.0")
bearer_scheme = HTTPBearer(auto_error=False)
allowed_origins = [origin.strip() for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if origin.strip()]
app.add_middleware(CORSMiddleware, allow_origins=allowed_origins, allow_credentials=False, allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"], allow_headers=["Authorization", "Content-Type"], max_age=600)


@app.exception_handler(RequestValidationError)
async def validation_error_without_submitted_values(request: Request, exc: RequestValidationError):
    # Pydantic's default error payload may echo invalid request values, including pasted content.
    errors = [{"loc": error.get("loc", []), "msg": error.get("msg", "Invalid value"), "type": error.get("type", "value_error")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.middleware("http")
async def set_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response

reports: list[dict] = []
scans: list[dict] = []

class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    media_type: Literal["text", "url", "image"] = "text"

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


def issue_session(user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    create_auth_session(token_hash, user_id, datetime.now(timezone.utc) + timedelta(days=7))
    return token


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

    authority = has_any("police", "cbi", "crime branch", "customs officer", "court officer", "income tax", "ed officer", "narcotics bureau", "cyber cell")
    arrest = has_any("arrest", "arresting", "digital arrest", "under investigation", "case against you")
    money_request = has_any("pay", "payment", "money", "transfer", "upi", "fine", "fee", "deposit")
    urgency = has_any("urgent", "immediately", "within 24 hours", "today", "right now", "now")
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

    kyc = has_any("kyc", "know your customer") and has_any("expire", "update", "suspend", "block", "verify", "limited")
    if kyc:
        score += 28
        category = "Fake KYC or account-blocking message"
        red_flags.append("KYC or account-blocking pressure")
        techniques.append("Fear of losing account access")
        evidence.extend([term for term in ("kyc", "expire", "update", "suspend", "block") if has_term(term)])

    electricity = has_any("electricity", "electric bill", "power bill", "electricity bill") and has_any("disconnect", "disconnection", "cut off", "suspend")
    if electricity:
        score += 27
        category = "Fake electricity bill warning"
        red_flags.append("Threatened service disconnection")
        techniques.append("Urgency and fear")
        evidence.extend([term for term in ("electricity", "electric bill", "power bill", "disconnect", "disconnection") if has_term(term)])

    otp_request = has_any("otp", "one time password", "verification code") and has_any("share", "tell", "send", "enter", "provide", "reply")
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

    if has_any("customer support", "customer care", "helpline", "support agent") and has_any("anydesk", "screen share", "remote access", "refund", "install this app"):
        score += 34
        category = "Fake customer-support scam"
        red_flags.append("Support impersonation with remote-access or refund pretext")
        techniques.append("Trust exploitation")
        evidence.extend([term for term in ("customer support", "customer care", "anydesk", "screen share", "remote access", "refund") if has_term(term)])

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

    if has_any("bank account", "account", "debit card") and has_any("blocked", "blocking", "suspended", "frozen"):
        score += 24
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
        "KYC or account-blocking pressure": "An unexpected account-blocking threat may be used to push you to a fake verification page.",
        "Threatened service disconnection": "Confirm any utility disconnection notice inside the provider's official app or contact channel.",
        "Request to disclose a one-time code": "Never share OTPs or verification codes with callers or message senders.",
        "Urgent payment or transfer pressure": "Urgency discourages independent checking. Pause before paying.",
        "Unverified link included in the message": "Rakshak did not open or check this link against a live threat feed.",
    }
    findings = []
    base_points = max(1, (score - 8) // max(1, len(set(red_flags))))
    for index, flag in enumerate(dict.fromkeys(red_flags)):
        severity = "critical" if "one-time code" in flag.lower() else "high" if any(word in flag.lower() for word in ("arrest", "impersonation", "credential")) else "medium"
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
        next_steps = ["End the call and do not stay isolated.", "Real authorities do not demand money through video calls.", "Verify through official channels.", "Report cyber financial fraud at 1930 or cybercrime.gov.in."]

    result = {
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
        "mode": "Explainable rules",
        "analysis_mode": "Explainable rule screen · no AI service configured",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    scans.insert(0, result)
    return result


async def apply_optional_ai_layer(text: str, result: dict) -> dict:
    """Use an explicitly configured OpenAI-compatible endpoint as a second opinion.

    No cloud call occurs unless both variables are configured. The deterministic rule
    result remains authoritative for explanations and is returned on any AI failure.
    """
    endpoint = os.getenv("AI_ANALYSIS_URL", "").strip()
    api_key = os.getenv("AI_ANALYSIS_API_KEY", "").strip()
    if not endpoint or not api_key:
        return result
    prompt = ("Assess this suspicious-message screening result. Return JSON only with "
        "risk_adjustment (-15..20), confidence (0..1), findings (max 3 short objects "
        "with title, explanation, severity), and summary. Do not claim certainty.\n"
        f"Existing rule result: {json.dumps({k: result.get(k) for k in ('risk_score', 'risk_tier', 'category', 'findings')})}\n"
        f"Message: {text[:6000]}")
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            response = await client.post(endpoint, headers={"Authorization": f"Bearer {api_key}"}, json={
                "model": os.getenv("AI_ANALYSIS_MODEL", "small-safety-model"),
                "messages": [{"role": "system", "content": "You are a cautious scam-safety second opinion."}, {"role": "user", "content": prompt}],
                "temperature": 0,
                "response_format": {"type": "json_object"},
            })
            response.raise_for_status()
            payload = response.json()
        content = payload.get("choices", [{}])[0].get("message", {}).get("content", payload)
        parsed = json.loads(content) if isinstance(content, str) else content
        adjustment = max(-15, min(20, int(parsed.get("risk_adjustment", 0))))
        ai_findings = parsed.get("findings", []) if isinstance(parsed.get("findings", []), list) else []
        for index, finding in enumerate(ai_findings[:3]):
            if not isinstance(finding, dict) or not finding.get("title") or not finding.get("explanation"): continue
            result["findings"].append({"code": f"ai-indicator-{index + 1}", "title": str(finding["title"])[:180], "explanation": str(finding["explanation"])[:700], "severity": str(finding.get("severity", "medium"))[:20], "points": 0})
        result["risk_score"] = max(0, min(100, int(result["risk_score"]) + adjustment))
        score = result["risk_score"]
        result["risk_level"] = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
        result["risk_tier"] = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
        result["analysis_mode"] = f"Hybrid screen · explainable rules + configured AI second opinion ({int(float(parsed.get('confidence', 0)) * 100)}% AI confidence)"
        result["ai_second_opinion"] = {"configured": True, "confidence": max(0, min(1, float(parsed.get("confidence", 0)))), "summary": str(parsed.get("summary", "AI second opinion added context; it is not a guarantee."))[:500]}
    except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError):
        result["ai_second_opinion"] = {"configured": True, "available": False, "summary": "The optional AI second opinion was unavailable; explainable rules were used."}
    return result

@app.post("/api/auth/supabase")
def exchange_supabase_session(payload: SupabaseExchangeRequest):
    """Exchange a verified Supabase access token for Rakshak API session scope."""
    supabase_url = os.getenv("SUPABASE_URL", "").rstrip("/")
    supabase_key = os.getenv("SUPABASE_ANON_KEY", "")
    if not supabase_url or not supabase_key:
        raise HTTPException(status_code=503, detail="Supabase session exchange is not configured on the API.")
    try:
        response = httpx.get(f"{supabase_url}/auth/v1/user", headers={"apikey": supabase_key, "Authorization": f"Bearer {payload.access_token}"}, timeout=8)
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
    return {"token": issue_session(user["id"]), "user": safe_user}


@app.post("/api/auth/logout")
def logout(user: dict = Depends(require_user), credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)):
    if credentials is not None:
        revoke_auth_session(hashlib.sha256(credentials.credentials.encode()).hexdigest())
    return {"status": "signed_out"}

@app.post("/api/family/invitations")
def invite_family(payload: InviteRequest, user: dict = Depends(require_user)):
    token = secrets.token_urlsafe(24)
    email = normalize_email(payload.email or payload.name)
    if email == normalize_email(user["email"]):
        raise HTTPException(status_code=422, detail="You cannot invite your own account.")
    display_name = payload.name.strip() if payload.email else email.split("@")[0]
    invited_role = "Guardian" if user.get("role") == "Parent" else "Parent"
    try:
        invitation = create_family_invitation(user["id"], email, display_name, invited_role, hashlib.sha256(token.encode()).hexdigest())
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error))
    return {**invitation, "invite_token": token}


@app.post("/api/family/invitations/accept")
def accept_invite(payload: AcceptInviteRequest, user: dict = Depends(require_user)):
    link = accept_family_invitation(hashlib.sha256(payload.token.encode()).hexdigest(), user["id"], user["email"], user.get("role", "Parent"))
    if link is None:
        raise HTTPException(status_code=400, detail="This invitation is invalid, expired, or addressed to another account.")
    return link


@app.post("/api/family/invitations/reject")
def reject_invite(payload: AcceptInviteRequest, user: dict = Depends(require_user)):
    rejected = update_family_invitation(hashlib.sha256(payload.token.encode()).hexdigest(), user["email"], "Rejected")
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
    return {"status": "ok", "history_storage": database_backend, "durable_storage": database_backend == "postgresql", "supabase_auth_configured": bool(os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_ANON_KEY")), "hybrid_ai_configured": bool(os.getenv("AI_ANALYSIS_URL") and os.getenv("AI_ANALYSIS_API_KEY")), "url_reputation_configured": False}


def notify_family_for_high_risk(owner_id: str, source_id: str, event_kind: str, result: dict) -> None:
    if result.get("risk_score", 0) < 65:
        return
    safe_kind = {"message": "message", "url": "link", "payment": "payment"}.get(event_kind, "safety")
    alert_result = {
        "category": "High-risk " + safe_kind + " check",
        "explanation": f"A linked family member’s {safe_kind} screen showed high-risk indicators. Contact them through a trusted channel.",
        "risk_score": result.get("risk_score", 0),
        "risk_level": result.get("risk_level", "Dangerous"),
        "risk_tier": result.get("risk_tier", "High"),
        "severity": "high",
        "findings": [],
    }
    for recipient_id in linked_user_ids(owner_id):
        record_safety_event("alert", alert_result, recipient_id, event_kind + "-alert:" + source_id)

@app.post("/api/scans")
async def create_scan(payload: ScanRequest, user: dict = Depends(require_user)):
    result = detect_scam(payload.text, payload.media_type)
    result = await apply_optional_ai_layer(payload.text, result)
    persist_result = {**result, "findings": [finding for finding in result.get("findings", []) if not str(finding.get("code", "")).startswith("ai-indicator-")]}
    saved_event = record_safety_event("message", persist_result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "message", result)
    return result

@app.post("/api/urls/check")
def check_url(payload: UrlRequest, user: dict = Depends(require_user)):
    raw = payload.value.strip()
    candidate = raw if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.IGNORECASE) else f"https://{raw}"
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
        findings.append({"code": code, "title": title, "explanation": explanation, "severity": severity, "points": points, "evidence": evidence})

    if not valid:
        add("invalid-url", "URL could not be parsed", "Enter a valid HTTP or HTTPS address. Do not follow malformed links.", "medium", 35, raw[:120])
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
        brands = {"paytm": ("paytm.com",), "phonepe": ("phonepe.com",), "sbi": ("sbi.co.in", "onlinesbi.sbi"), "hdfc": ("hdfcbank.com",), "icici": ("icicibank.com",), "google": ("google.com", "google.co.in")}
        for brand, domains in brands.items():
            official = any(host == domain or host.endswith(f".{domain}") for domain in domains)
            if brand in host and not official:
                add(f"brand-lookalike-{brand}", "Brand name appears outside its official domain", f"The hostname contains {brand} but is not a known {brand} domain. Brand words do not prove affiliation.", "high", 25, host)
        public_suffix_domain = (payload.registrable_domain or "").lower().rstrip(".")
        if public_suffix_domain and (host == public_suffix_domain or host.endswith("." + public_suffix_domain)):
            if public_suffix_domain != host:
                subdomain = host[:-(len(public_suffix_domain) + 1)]
                if any(brand in subdomain for brand in ("paytm", "phonepe", "sbi", "hdfc", "icici", "google", "upi")):
                    add("brand-in-subdomain", "Payment or service brand appears only in a subdomain", "The registered domain is the site owner; a familiar brand in a subdomain does not establish affiliation.", "high", 25, public_suffix_domain)
        if parsed.scheme == "http":
            add("no-https", "Connection does not use HTTPS", "This URL uses HTTP. HTTPS alone would not prove the site is legitimate.", "low", 10, "http")
        suspicious = [key for key in parse_qs(parsed.query).keys() if re.match(r"^(redirect|return|continue|next|url|target|token|otp|pin|password|passwd|secret)$", key, re.IGNORECASE)]
        if suspicious:
            add("sensitive-url-params", "Sensitive or redirect-style query parameters", "These parameters can pass credentials or redirects. Never enter private information through an unsolicited link.", "medium", min(24, 12 + len(suspicious) * 3), ", ".join(suspicious))

    score = min(100, 5 + sum(item["points"] for item in findings))
    tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    level = "Dangerous" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
    recommendation = "Do not open or enter information on this address. Find the organization through its official app or a manually typed address." if tier in {"High", "Critical"} else "Confirm the full domain through a separate trusted channel before entering information." if tier == "Medium" else "No strong URL warning was found. This is not a guarantee of safety."
    result = {
        "risk_score": score,
        "risk_tier": tier,
        "risk_level": level,
        "category": "Suspicious URL indicators" if findings else "No obvious URL warning indicators",
        "findings": findings,
        "explanation": " ".join(item["explanation"] for item in findings) if findings else "No obvious URL warning indicators were found in this offline check.",
        "recommended_next_steps": [recommendation],
        "analysis_mode": "Offline URL structure check · no network lookup",
        "url": raw,
        "hostname": host or None,
        "registrable_domain": public_suffix_domain if valid and public_suffix_domain and (host == public_suffix_domain or host.endswith("." + public_suffix_domain)) else None,
        "certificate_checked": False,
        "threat_feed_checked": False,
        "reputation_provider": "not_configured",
        "reputation_lookup_at": None,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    saved_event = record_safety_event("url", result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "url", result)
    return result

@app.post("/api/upi/check")
def check_upi(payload: UpiRequest, user: dict = Depends(require_user)):
    value = payload.value.strip()
    parsed = urlparse(value)
    params = parse_qs(parsed.query) if parsed.scheme == "upi" else {}
    upi_id = params.get("pa", [None])[0]
    name = params.get("pn", [None])[0] or payload.recipient_name
    amount = params.get("am", [None])[0]
    description = params.get("tn", [""])[0]
    if "@" not in (upi_id or ""):
        upi_id = value if "@" in value else None

    red_flags = []
    if parsed.scheme == "upi" and parsed.netloc.lower() not in {"pay", ""}:
        red_flags.append("Unexpected UPI URI action")
    for key in ("pa", "pn", "am", "cu", "tn"):
        if len(params.get(key, [])) > 1:
            red_flags.append(f"Duplicate {key} payment parameter")
    try:
        amount_value = float(amount) if amount is not None else payload.amount
    except ValueError:
        amount_value = payload.amount
        red_flags.append("Amount could not be parsed from the payment URI")
    if amount_value is not None and (not math.isfinite(amount_value) or amount_value <= 0):
        amount_value = None
        red_flags.append("Payment amount must be a positive finite number")
    score = 8
    if not upi_id:
        score += 15
        red_flags.append("UPI recipient could not be identified")
    elif not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,254}@[a-zA-Z][a-zA-Z0-9]{1,62}", upi_id):
        score += 22
        red_flags.append("UPI ID format looks unusual")
    if payload.recipient_familiar is False:
        score += 18
        red_flags.append("Recipient is marked as unfamiliar")
    if amount_value is not None and amount_value >= 100000:
        score += 30
        red_flags.append("Very large payment amount: verify independently")
    elif amount_value is not None and amount_value >= 25000:
        score += 20
        red_flags.append("Large payment amount: review carefully")
    payment_context = (value + " " + description).lower()
    if any(word in payment_context for word in ["refund", "lottery", "police", "reward", "verify", "electricity", "reconnect", "disconnect"]):
        score += 28
        red_flags.append("Payment context contains common scam pretexts")
    if any(word in payment_context for word in ["urgent", "immediately", "right now", "today"]) and any(word in payment_context for word in ["pay", "transfer", "send", "fee"]):
        score += 18
        red_flags.append("Urgent payment pressure in the payment description")
    score = min(score, 100)
    if score >= 65:
        level = "Dangerous"
    elif score >= 30:
        level = "Suspicious"
    else:
        level = "Safe"

    risk_tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    findings = [{
        "code": f"upi-indicator-{index + 1}",
        "title": flag,
        "explanation": "This is a structural or contextual warning only. It does not confirm that a recipient is fraudulent.",
        "severity": "high" if "community" in flag.lower() or "duplicate" in flag.lower() else "medium",
        "points": max(1, (score - 8) // max(1, len(red_flags))),
    } for index, flag in enumerate(dict.fromkeys(red_flags))]

    result = {
        "recipient_name": name,
        "upi_id": upi_id,
        "amount": f"{amount_value:g}" if amount_value is not None else None,
        "recipient_familiar": payload.recipient_familiar,
        "risk_score": score,
        "risk_level": level,
        "risk_tier": risk_tier,
        "category": "UPI request indicators" if red_flags else "No obvious UPI warning indicators",
        "findings": findings,
        "explanation": "Illustrative screen only. Rakshak cannot verify that a recipient is legitimate or freeze a real UPI transaction.",
        "red_flags": red_flags,
        "next_steps": ["Confirm the recipient through a trusted channel.", "Do not enter OTP or UPI PIN on a link.", "Cancel if the payment context is unexpected."],
        "recommended_next_steps": ["Confirm the recipient through a trusted channel.", "Never share UPI PINs, OTPs, or passwords.", "Cancel if the payment context is unexpected."],
        "analysis_mode": "Backend rule-based screen · no bank verification",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    scans.insert(0, {"risk_score": score, "risk_level": level, "category": "UPI payment check", "timestamp": result["timestamp"]})
    risk_tier = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"
    result["risk_tier"] = risk_tier
    result["category"] = "UPI request indicators" if red_flags else "No obvious UPI warning indicators"
    result["findings"] = [{
        "code": f"upi-indicator-{index + 1}",
        "title": flag,
        "explanation": "This is a structural or contextual warning only. It does not confirm that a recipient is fraudulent.",
        "severity": "high" if "community" in flag.lower() or "duplicate" in flag.lower() else "medium",
        "points": max(1, (score - 8) // max(1, len(red_flags))),
    } for index, flag in enumerate(red_flags)]
    result["recommended_next_steps"] = result["next_steps"]
    result["analysis_mode"] = "Backend rule-based screen · no bank verification"
    saved_event = record_safety_event("payment", result, user["id"])
    notify_family_for_high_risk(user["id"], saved_event["id"], "payment", result)
    return result

@app.get("/api/history")
def get_history(limit: int = 100, user: dict = Depends(require_user)):
    return {"events": list_safety_events(user["id"], limit)}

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
    alert = {"title": safe_title, "detail": safe_titles[safe_title], "severity": "high" if safe_title != "Family safety check-in" else "medium"}
    alert_result = {
        "category": alert["title"],
        "explanation": alert["detail"],
        "risk_score": 0,
        "risk_level": "Safe",
        "risk_tier": "Low",
        "severity": alert["severity"],
        "findings": [],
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
    return {**get_analytics(user["id"]), "scans": list_safety_events(user["id"], 20), "reports": len(list_community_reports(user["id"]))}
