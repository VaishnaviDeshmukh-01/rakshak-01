from datetime import datetime, timezone
import hashlib
import os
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
    media_type: Literal["text", "url", "image", "audio", "video"] = "text"

class UpiRequest(BaseModel):
    value: str = Field(min_length=1, max_length=2000)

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
    red_flags = []
    techniques = []

    arrest_words = ["police", "cbi", "cyber crime", "arrest", "digital arrest", "video call"]
    if any(word in sample for word in arrest_words):
        red_flags.extend(["Authority impersonation", "Threat of arrest", "Instruction to remain isolated"])
        techniques.extend(["Fear", "Authority pressure", "Isolation"])
    if any(word in sample for word in ["urgent", "immediately", "within", "today", "now"]):
        red_flags.append("Artificial urgency")
        techniques.append("Scarcity pressure")
    if any(word in sample for word in ["upi", "pay", "payment", "money", "transfer", "fee", "fine"]):
        red_flags.append("Request for money or transfer")
        techniques.append("Financial pressure")
    if any(word in sample for word in ["otp", "password", "pin", "aadhaar", "bank details"]):
        red_flags.append("Requests for sensitive credentials")
        techniques.append("Credential harvesting")
    if any(word in sample for word in ["link", "http", "http:", "bit.ly", "shorturl"]):
        red_flags.append("Suspicious or shortened link")
    if any(word in sample for word in ["electricity", "electric bill", "power connection"]):
        red_flags.append("Bill-payment pretext")

    score = min(100, 18 * len(set(red_flags)))
    if not red_flags:
        score = 12
        level = "Safe"
        category = "No obvious scam indicators"
    elif score >= 65:
        level = "Dangerous"
        category = "Digital arrest or financial coercion" if "Threat of arrest" in red_flags else "Impersonation or payment scam"
    else:
        level = "Suspicious"
        category = "Potential payment or impersonation scam"

    next_steps = ["Do not share OTPs, PINs or passwords.", "Call the organisation through its official number."]
    if level != "Safe":
        next_steps.insert(0, "Pause and contact a trusted family member.")
    if "Threat of arrest" in red_flags:
        next_steps = ["End the call and do not stay isolated.", "Real authorities do not demand money through video calls.", "Verify through official police or CBI channels.", "Report to 1930 or cybercrime.gov.in."]

    result = {
        "risk_score": score,
        "risk_level": level,
        "category": category,
        "explanation": "The analysis found indicators commonly associated with coercive or deceptive messages. This is a screening result, not a guarantee.",
        "red_flags": list(dict.fromkeys(red_flags)),
        "psychological_techniques": list(dict.fromkeys(techniques)),
        "recommended_next_steps": next_steps,
        "mode": "Rule-based demo" if media_type != "image" else "Image screening demo",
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
    name = params.get("pn", [None])[0]
    amount = params.get("am", [None])[0]
    if "@" not in (upi_id or ""):
        upi_id = value if "@" in value else None

    red_flags = []
    amount_value = float(amount) if amount else None
    if not upi_id:
        red_flags.append("UPI recipient could not be identified")
    if amount_value and amount_value >= 10000:
        red_flags.append("Large amount: review carefully")
    if any(word in value.lower() for word in ["refund", "lottery", "police", "reward"]):
        red_flags.append("Unusual payment context")

    score = min(100, 25 * len(red_flags) + (20 if amount_value and amount_value >= 10000 else 0))
    if score >= 65:
        level = "Dangerous"
    elif score >= 25:
        level = "Suspicious"
    else:
        level = "Safe"

    result = {
        "recipient_name": name,
        "upi_id": upi_id,
        "amount": amount,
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
