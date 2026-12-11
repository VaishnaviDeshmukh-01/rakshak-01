from datetime import datetime, timezone
import hashlib
import os
import re
import secrets
from typing import Literal
from urllib.parse import parse_qs, urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="Rakshak API", version="1.0.0")
allowed_origins = [origin.strip() for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if origin.strip()]
app.add_middleware(CORSMiddleware, allow_origins=allowed_origins, allow_credentials=False, allow_methods=["*"], allow_headers=["*"])

alerts: list[dict] = []
reports: list[dict] = []
scans: list[dict] = []
family_members = [
    {"id": "1", "name": "Aarav Sharma", "role": "Parent", "status": "Protected", "initials": "AS"},
    {"id": "2", "name": "Meera Sharma", "role": "Guardian", "status": "Online", "initials": "MS"},
]
users: dict[str, dict] = {}
sessions: dict[str, str] = {}
invitations: list[dict] = []

class ScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    media_type: Literal["text", "url"] = "text"

class UpiRequest(BaseModel):
    value: str = Field(min_length=1, max_length=2000)
    recipient_name: str | None = Field(default=None, max_length=120)
    amount: float | None = Field(default=None, ge=0, le=10000000)
    recipient_familiar: bool | None = None
    community_reported: bool = False

class ReportRequest(BaseModel):
    kind: Literal["upi", "phone", "url"]
    value: str = Field(min_length=2, max_length=500)

class AuthRequest(BaseModel):
    name: str = Field(default="", max_length=100)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["Parent", "Guardian"] = "Parent"

class InviteRequest(BaseModel):
    name: str = Field(min_length=2, max_length=254)


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    password_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), password_salt.encode(), 120000).hex()
    return digest, password_salt


def detect_scam(text: str, media_type: str) -> dict:
    sample = text.lower()
    red_flags: list[str] = []
    techniques: list[str] = []
    evidence: list[str] = []
    category = "No obvious scam indicators"
    score = 8

    def has_any(*terms: str) -> bool:
        return any(term in sample for term in terms)

    authority = has_any("police", "cbi", "crime branch", "customs officer", "court officer")
    arrest = has_any("arrest", "digital arrest", "under investigation", "case against you")
    money_request = has_any("pay", "payment", "money", "transfer", "upi", "fine", "fee", "deposit")
    urgency = has_any("urgent", "immediately", "within 24 hours", "today", "right now", "now")
    link_match = re.search(r"(?:https?://|www\.|bit\.ly/|tinyurl\.com/|t\.co/)[^\s]+", sample)

    if authority and arrest:
        score += 32
        category = "Digital arrest impersonation"
        red_flags.extend(["Police or agency impersonation", "Threat of arrest"])
        techniques.extend(["Fear", "Authority pressure"])
        evidence.extend([term for term in ("police", "cbi", "arrest", "investigation") if term in sample])
        if has_any("video call", "stay on the call", "do not tell anyone", "stay alone", "isolate"):
            score += 14
            red_flags.append("Video-call intimidation or isolation")
            techniques.append("Isolation")
            evidence.extend([term for term in ("video call", "do not tell anyone", "stay alone") if term in sample])

    kyc = has_any("kyc", "know your customer") and has_any("expire", "update", "suspend", "block", "verify", "limited")
    if kyc:
        score += 28
        category = "Fake KYC or account-blocking message"
        red_flags.append("KYC or account-blocking pressure")
        techniques.append("Fear of losing account access")
        evidence.extend([term for term in ("kyc", "expire", "update", "suspend", "block") if term in sample])

    electricity = has_any("electricity", "electric bill", "power bill", "electricity bill") and has_any("disconnect", "disconnection", "cut off", "suspend")
    if electricity:
        score += 27
        category = "Fake electricity bill warning"
        red_flags.append("Threatened service disconnection")
        techniques.append("Urgency and fear")
        evidence.extend([term for term in ("electricity", "electric bill", "power bill", "disconnect", "disconnection") if term in sample])

    otp_request = has_any("otp", "one time password", "verification code") and has_any("share", "tell", "send", "enter", "provide", "reply")
    if otp_request:
        score += 34
        category = "OTP or credential theft attempt"
        red_flags.append("Request to disclose a one-time code")
        techniques.append("Credential harvesting")
        evidence.extend([term for term in ("otp", "one time password", "verification code", "share", "enter") if term in sample])

    if has_any("customer support", "customer care", "helpline", "support agent") and has_any("anydesk", "screen share", "remote access", "refund", "install this app"):
        score += 34
        category = "Fake customer-support scam"
        red_flags.append("Support impersonation with remote-access or refund pretext")
        techniques.append("Trust exploitation")
        evidence.extend([term for term in ("customer support", "customer care", "anydesk", "screen share", "remote access", "refund") if term in sample])

    if has_any("lottery", "prize winner", "you have won", "claim your reward") and money_request:
        score += 30
        category = "Lottery or reward-fee scam"
        red_flags.append("Prize claim linked to a payment request")
        techniques.extend(["Reward bait", "Financial pressure"])
        evidence.extend([term for term in ("lottery", "prize winner", "you have won", "claim your reward") if term in sample])

    if has_any("bank account", "account", "debit card") and has_any("blocked", "blocking", "suspended", "frozen"):
        score += 24
        category = "Bank account blocking threat"
        red_flags.append("Threat of account suspension")
        techniques.append("Fear of loss")
        evidence.extend([term for term in ("bank account", "blocked", "blocking", "suspended", "frozen") if term in sample])

    if urgency and money_request:
        score += 18
        red_flags.append("Urgent payment or transfer pressure")
        techniques.append("Artificial urgency")
        evidence.extend([term for term in ("urgent", "immediately", "within 24 hours", "today", "right now", "now") if term in sample])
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
        level = "Dangerous" if score >= 65 else "Suspicious" if score >= 25 else "Safe"
        evidence_text = ", ".join(dict.fromkeys(evidence)) or "coercive or unusual wording"
        explanation = f"The message contains indicators such as {evidence_text}. These patterns can be used to pressure people into sharing information or sending money. This screening is not a guarantee."

    next_steps = ["Do not share OTPs, UPI PINs, passwords, or banking details.", "Verify the claim using an official contact method."]
    if level != "Safe":
        next_steps.insert(0, "Pause and show this message to a trusted family member.")
    if category == "Digital arrest impersonation":
        next_steps = ["End the call and do not stay isolated.", "Real authorities do not demand money through video calls.", "Verify through official channels.", "Report cyber financial fraud at 1930 or cybercrime.gov.in."]

    result = {
        "risk_score": score,
        "risk_level": level,
        "category": category,
        "explanation": "The analysis found indicators commonly associated with coercive or deceptive messages. This is a screening result, not a guarantee.",
        "red_flags": list(dict.fromkeys(red_flags)),
        "psychological_techniques": list(dict.fromkeys(techniques)),
        "evidence": list(dict.fromkeys(evidence)),
        "recommended_next_steps": next_steps,
        "mode": "Rule-based demo",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    scans.insert(0, result)
    return result

@app.post("/api/auth/register")
def register(payload: AuthRequest):
    email = payload.email.strip().lower()
    if email in users:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    password_hash, salt = hash_password(payload.password)
    user_id = f"user-{len(users)+1}"
    users[email] = {"id": user_id, "name": payload.name or email.split("@")[0], "email": email, "role": payload.role, "password_hash": password_hash, "salt": salt}
    token = secrets.token_urlsafe(32)
    sessions[token] = email
    return {"token": token, "user": {"id": user_id, "name": users[email]["name"], "email": email, "role": payload.role}}

@app.post("/api/auth/login")
def login(payload: AuthRequest):
    email = payload.email.strip().lower()
    user = users.get(email)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid demo account details.")
    password_hash, _ = hash_password(payload.password, user["salt"])
    if not secrets.compare_digest(password_hash, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid demo account details.")
    token = secrets.token_urlsafe(32)
    sessions[token] = email
    return {"token": token, "user": {"id": user["id"], "name": user["name"], "email": email, "role": user["role"]}}

@app.post("/api/family/invitations")
def invite_family(payload: InviteRequest):
    token = secrets.token_urlsafe(24)
    invitation = {"id": f"invite-{len(invitations)+1}", "name": payload.name.strip(), "status": "Pending", "token": token, "created_at": datetime.now(timezone.utc).isoformat()}
    invitations.insert(0, invitation)
    return {"id": invitation["id"], "name": invitation["name"], "status": invitation["status"]}

@app.get("/api/health")
def health():
    return {"status": "ok", "demo_mode": True, "gemini_configured": bool(os.getenv("GEMINI_API_KEY"))}

@app.post("/api/scans")
def create_scan(payload: ScanRequest):
    return detect_scam(payload.text, payload.media_type)

@app.post("/api/upi/check")
def check_upi(payload: UpiRequest):
    value = payload.value.strip()
    parsed = urlparse(value)
    params = parse_qs(parsed.query) if parsed.scheme == "upi" else {}
    upi_id = params.get("pa", [None])[0]
    name = params.get("pn", [None])[0] or payload.recipient_name
    amount = params.get("am", [None])[0]
    if "@" not in (upi_id or ""):
        upi_id = value if "@" in value else None

    red_flags = []
    try:
        amount_value = float(amount) if amount is not None else payload.amount
    except ValueError:
        amount_value = payload.amount
        red_flags.append("Amount could not be parsed from the payment URI")
    score = 8
    if not upi_id:
        score += 15
        red_flags.append("UPI recipient could not be identified")
    if payload.recipient_familiar is False:
        score += 18
        red_flags.append("Recipient is marked as unfamiliar")
    if payload.community_reported:
        score += 65
        red_flags.append("This recipient is flagged by community reports")
    if amount_value is not None and amount_value >= 100000:
        score += 30
        red_flags.append("Very large payment amount: verify independently")
    elif amount_value is not None and amount_value >= 25000:
        score += 20
        red_flags.append("Large payment amount: review carefully")
    if any(word in value.lower() for word in ["refund", "lottery", "police", "reward", "verify", "electricity", "reconnect", "disconnect"]):
        score += 28
        red_flags.append("Payment context contains common scam pretexts")
    score = min(score, 100)
    if score >= 65:
        level = "Dangerous"
    elif score >= 25:
        level = "Suspicious"
    else:
        level = "Safe"

    result = {
        "recipient_name": name,
        "upi_id": upi_id,
        "amount": amount if amount is not None else (str(payload.amount) if payload.amount is not None else None),
        "recipient_familiar": payload.recipient_familiar,
        "community_reported": payload.community_reported,
        "risk_score": score,
        "risk_level": level,
        "explanation": "Illustrative screen only. Rakshak cannot verify that a recipient is legitimate or freeze a real UPI transaction.",
        "red_flags": red_flags,
        "next_steps": ["Confirm the recipient through a trusted channel.", "Do not enter OTP or UPI PIN on a link.", "Cancel if the payment context is unexpected."],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    scans.insert(0, {"risk_score": score, "risk_level": level, "category": "UPI payment check", "timestamp": result["timestamp"]})
    return result

@app.get("/api/family")
def get_family():
    return {"members": family_members}

@app.get("/api/alerts")
def get_alerts():
    return {"alerts": alerts or [
        {"id": "demo-1", "title": "Digital arrest message detected", "detail": "A suspicious call and payment threat was reported", "severity": "high", "time": "12 minutes ago", "reviewed": False},
        {"id": "demo-2", "title": "Unknown UPI recipient", "detail": "Payment request requires family review", "severity": "medium", "time": "1 hour ago", "reviewed": False},
    ]}

@app.post("/api/alerts")
def create_alert(payload: dict):
    alert = {"id": f"alert-{len(alerts)+1}", "time": datetime.now(timezone.utc).isoformat(), "reviewed": False, **payload}
    alerts.insert(0, alert)
    return alert

@app.get("/api/reports")
def get_reports():
    return {"reports": reports}

@app.post("/api/reports")
def create_report(payload: ReportRequest):
    normalized = payload.value.strip().lower()
    for report in reports:
        if report["kind"] == payload.kind and report["value"] == normalized:
            report["count"] += 1
            report["updated_at"] = datetime.now(timezone.utc).isoformat()
            return report
    report = {"id": f"report-{len(reports)+1}", "kind": payload.kind, "value": normalized, "count": 1, "created_at": datetime.now(timezone.utc).isoformat()}
    reports.insert(0, report)
    return report

@app.get("/api/analytics")
def analytics():
    return {"total_scans": len(scans) or 18, "dangerous": 5, "suspicious": 7, "safe": 6, "scans": scans[:20], "reports": len(reports)}
