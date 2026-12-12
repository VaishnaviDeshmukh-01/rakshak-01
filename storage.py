import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./rakshak.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
if (os.getenv("RENDER", "").lower() == "true" or os.getenv("ENVIRONMENT", "").lower() == "production") and DATABASE_URL.startswith("sqlite"):
    raise RuntimeError("Production requires a managed PostgreSQL DATABASE_URL; SQLite fallback is disabled.")
_engine_options = {"connect_args": {"check_same_thread": False}} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, **_engine_options)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class SafetyEvent(Base):
    __tablename__ = "safety_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str | None] = mapped_column(String(100), index=True, nullable=True)
    event_type: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(180))
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(24), index=True)
    risk_tier: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str | None] = mapped_column(String(24), nullable=True)
    is_read: Mapped[bool] = mapped_column(default=False, nullable=False)
    source_event_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
    remediation_json: Mapped[str] = mapped_column(Text, default="[]")
    target_summary: Mapped[str | None] = mapped_column(String(255), nullable=True)
    limitations: Mapped[str | None] = mapped_column(Text, nullable=True)
    analysis_mode: Mapped[str | None] = mapped_column(String(160), nullable=True)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    explanation: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class CommunityReport(Base):
    __tablename__ = "community_reports"
    __table_args__ = (UniqueConstraint("owner_id", "kind", "value", name="uq_owner_report_indicator"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(String(100), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(500))
    count: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class UserAccount(Base):
    __tablename__ = "user_accounts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(16))
    password_hash: Mapped[str] = mapped_column(String(128))
    password_salt: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("user_accounts.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class FamilyLink(Base):
    __tablename__ = "family_links"
    __table_args__ = (UniqueConstraint("owner_id", "invited_email", name="uq_family_invite_email"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(ForeignKey("user_accounts.id", ondelete="CASCADE"), index=True)
    member_id: Mapped[str | None] = mapped_column(ForeignKey("user_accounts.id", ondelete="SET NULL"), index=True, nullable=True)
    invited_email: Mapped[str] = mapped_column(String(254), index=True)
    invited_name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(16), default="Guardian")
    status: Mapped[str] = mapped_column(String(16), default="Pending", index=True)
    invite_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


Base.metadata.create_all(engine)
with engine.begin() as connection:
    existing_columns = {column["name"] for column in inspect(engine).get_columns("safety_events")}
    if "owner_id" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN owner_id VARCHAR(100)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_safety_events_owner_id ON safety_events (owner_id)"))
    if "severity" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN severity VARCHAR(24)"))
    if "is_read" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN is_read BOOLEAN NOT NULL DEFAULT FALSE"))
    if "source_event_id" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN source_event_id VARCHAR(100)"))
    if "remediation_json" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN remediation_json TEXT NOT NULL DEFAULT '[]'"))
    if "target_summary" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN target_summary VARCHAR(255)"))
    if "limitations" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN limitations TEXT"))
    if "analysis_mode" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN analysis_mode VARCHAR(160)"))
    if "metadata_json" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'"))
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_safety_event_source_per_owner ON safety_events (owner_id, source_event_id)"))
    link_columns = {column["name"] for column in inspect(engine).get_columns("family_links")}
    if "expires_at" not in link_columns:
        connection.execute(text("ALTER TABLE family_links ADD COLUMN expires_at TIMESTAMP"))


def record_safety_event(event_type: str, result: dict, owner_id: str, source_event_id: str | None = None) -> dict:
    findings = result.get("findings", [])
    safe_findings = [{
        "code": str(item.get("code", "indicator"))[:80],
        "title": str(item.get("title", "Indicator"))[:180],
        "explanation": str(item.get("explanation", ""))[:700],
        "severity": str(item.get("severity", "info"))[:20],
        "points": max(0, min(100, int(item.get("points", 0)))),
        **({"evidence": str(item.get("evidence"))[:180]} if item.get("evidence") else {}),
    } for item in findings[:25]]
    remediation = [str(step)[:300] for step in (result.get("recommended_next_steps") or [])[:12]]
    safe_meta = result.get("safe_metadata") if isinstance(result.get("safe_metadata"), dict) else {}
    if source_event_id:
        with SessionLocal() as session:
            existing = session.scalar(select(SafetyEvent).where(SafetyEvent.owner_id == owner_id, SafetyEvent.source_event_id == source_event_id))
            if existing:
                return serialize_event(existing)
    event = SafetyEvent(
        id=str(uuid.uuid4()),
        owner_id=owner_id,
        event_type=event_type[:24],
        title=str(result.get("category", "Safety check"))[:180],
        risk_score=max(0, min(100, int(result.get("risk_score", 0)))),
        risk_level=str(result.get("risk_level", "Safe"))[:24],
        risk_tier=str(result.get("risk_tier", "Low"))[:24],
        severity=str(result.get("severity", ""))[:24] or None,
        findings_json=json.dumps(safe_findings),
        remediation_json=json.dumps(remediation),
        target_summary=str(result.get("target_summary"))[:255] if result.get("target_summary") else None,
        limitations=str(result.get("limitations"))[:1000] if result.get("limitations") else None,
        analysis_mode=str(result.get("analysis_mode"))[:160] if result.get("analysis_mode") else None,
        metadata_json=json.dumps(safe_meta),
        explanation=str(result.get("explanation", ""))[:2000],
        is_read=bool(result.get("is_read", False)),
        source_event_id=source_event_id,
    )
    try:
        with SessionLocal() as session:
            session.add(event)
            session.commit()
            session.refresh(event)
    except IntegrityError:
        if not source_event_id:
            raise
        with SessionLocal() as session:
            existing = session.scalar(select(SafetyEvent).where(SafetyEvent.owner_id == owner_id, SafetyEvent.source_event_id == source_event_id))
            if existing is None:
                raise
            return serialize_event(existing)
    return serialize_event(event)


def serialize_event(event: SafetyEvent) -> dict:
    def safe_json(raw: str | None, fallback):
        if not raw:
            return fallback
        try:
            return json.loads(raw)
        except ValueError:
            return fallback

    return {
        "id": event.id,
        "event_type": event.event_type,
        "title": event.title,
        "risk_score": event.risk_score,
        "risk_level": event.risk_level,
        "risk_tier": event.risk_tier,
        "severity": event.severity,
        "target_summary": event.target_summary,
        "findings": safe_json(event.findings_json, []),
        "remediation": safe_json(event.remediation_json, []),
        "limitations": event.limitations,
        "analysis_mode": event.analysis_mode,
        "metadata": safe_json(event.metadata_json, {}),
        "explanation": event.explanation,
        "timestamp": event.created_at.isoformat(),
        "is_read": event.is_read,
    }


def get_safety_event(event_id: str, owner_id: str) -> dict | None:
    with SessionLocal() as session:
        event = session.scalar(select(SafetyEvent).where(SafetyEvent.id == event_id, SafetyEvent.owner_id == owner_id))
        return serialize_event(event) if event else None


def list_safety_events(owner_id: str, limit: int = 100) -> list[dict]:
    safe_limit = max(1, min(200, limit))
    with SessionLocal() as session:
        events = session.scalars(select(SafetyEvent).where(SafetyEvent.owner_id == owner_id).order_by(SafetyEvent.created_at.desc()).limit(safe_limit)).all()
        return [serialize_event(event) for event in events]


def get_analytics(owner_id: str) -> dict:
    with SessionLocal() as session:
        events = session.scalars(select(SafetyEvent).where(SafetyEvent.owner_id == owner_id)).all()
        scan_events = [e for e in events if e.event_type != "alert"]
        alert_events = [e for e in events if e.event_type == "alert"]
        total = len(scan_events)
        level_counts = {"Dangerous": 0, "Suspicious": 0, "Safe": 0}
        tier_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        type_counts = {"message": 0, "website": 0, "url": 0, "payment": 0}
        finding_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for ev in scan_events:
            if ev.risk_level in level_counts:
                level_counts[ev.risk_level] += 1
            if ev.risk_tier in tier_counts:
                tier_counts[ev.risk_tier] += 1
            if ev.event_type in type_counts:
                type_counts[ev.event_type] += 1
            try:
                parsed_findings = json.loads(ev.findings_json or "[]")
                for finding in parsed_findings:
                    sev = str(finding.get("severity", "info")).lower()
                    if sev in finding_counts:
                        finding_counts[sev] += 1
            except ValueError:
                pass

        unread_alerts = sum(1 for a in alert_events if not a.is_read)
        if total > 0:
            avg_risk = sum(ev.risk_score for ev in scan_events) / total
            security_score = max(0, min(100, round(100 - avg_risk)))
        else:
            security_score = None

        return {
            "total_scans": total,
            "dangerous": level_counts["Dangerous"],
            "suspicious": level_counts["Suspicious"],
            "safe": level_counts["Safe"],
            "critical": tier_counts["Critical"],
            "high": tier_counts["High"],
            "medium": tier_counts["Medium"],
            "low": tier_counts["Low"],
            "finding_counts": finding_counts,
            "by_type": type_counts,
            "unread_alerts": unread_alerts,
            "security_score": security_score,
        }


def create_community_report(owner_id: str, kind: str, value: str) -> dict:
    normalized = value.strip().lower()
    with SessionLocal() as session:
        report = session.scalar(select(CommunityReport).where(
            CommunityReport.owner_id == owner_id,
            CommunityReport.kind == kind,
            CommunityReport.value == normalized,
        ))
        if report:
            report.count += 1
        else:
            report = CommunityReport(owner_id=owner_id, kind=kind, value=normalized)
            session.add(report)
        session.commit()
        session.refresh(report)
        return {"id": report.id, "kind": report.kind, "value": report.value, "count": report.count, "created_at": report.created_at.isoformat()}


def list_community_reports(owner_id: str) -> list[dict]:
    with SessionLocal() as session:
        reports = session.scalars(select(CommunityReport).where(CommunityReport.owner_id == owner_id).order_by(CommunityReport.created_at.desc())).all()
        return [{"id": report.id, "kind": report.kind, "value": report.value, "count": report.count, "created_at": report.created_at.isoformat()} for report in reports]


def create_family_invitation(owner_id: str, invited_email: str, invited_name: str, invited_role: str, token_hash: str) -> dict:
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        link = session.scalar(select(FamilyLink).where(FamilyLink.owner_id == owner_id, FamilyLink.invited_email == invited_email))
        if link is not None and link.status not in {"Revoked", "Rejected", "Expired", "Removed"}:
            raise ValueError("An active family invitation or relationship already exists for this email.")
        if link is None:
            link = FamilyLink(owner_id=owner_id, invited_email=invited_email, invited_name=invited_name, role=invited_role, invite_token_hash=token_hash)
            session.add(link)
        else:
            link.member_id = None
            link.invited_name = invited_name
            link.role = invited_role
            link.status = "Pending"
            link.invite_token_hash = token_hash
            link.created_at = now
            link.accepted_at = None
        link.expires_at = now + timedelta(days=7)
        session.commit()
        session.refresh(link)
        return {"id": link.id, "email": link.invited_email, "name": link.invited_name, "role": link.role, "status": link.status, "created_at": link.created_at.isoformat()}


def accept_family_invitation(token_hash: str, member_id: str, member_email: str, member_role: str) -> dict | None:
    with SessionLocal() as session:
        link = session.scalar(select(FamilyLink).where(FamilyLink.invite_token_hash == token_hash, FamilyLink.status == "Pending"))
        if link is None or link.invited_email != member_email or link.role != member_role:
            return None
        expiry = link.expires_at
        if expiry:
            expiry = expiry.replace(tzinfo=timezone.utc) if expiry.tzinfo is None else expiry
            if expiry <= datetime.now(timezone.utc):
                link.status = "Expired"
                session.commit()
                return None
        link.member_id = member_id
        link.status = "Connected"
        link.accepted_at = datetime.now(timezone.utc)
        session.commit()
        return {"id": link.id, "owner_id": link.owner_id, "member_id": link.member_id, "name": link.invited_name, "role": link.role, "status": link.status}


def list_family_links(user_id: str) -> list[dict]:
    with SessionLocal() as session:
        links = session.scalars(select(FamilyLink).where((FamilyLink.owner_id == user_id) | (FamilyLink.member_id == user_id)).order_by(FamilyLink.created_at.desc())).all()
        result = []
        for link in links:
            other_id = link.member_id if link.owner_id == user_id else link.owner_id
            other = session.get(UserAccount, other_id) if other_id else None
            result.append({"id": link.id, "name": other.name if other else link.invited_name, "email": other.email if other else link.invited_email, "role": link.role, "status": link.status, "is_owner": link.owner_id == user_id, "created_at": link.created_at.isoformat(), "expires_at": link.expires_at.isoformat() if link.expires_at else None})
        return result


def update_family_invitation(token_hash: str, member_email: str, status: str) -> bool:
    with SessionLocal() as session:
        link = session.scalar(select(FamilyLink).where(FamilyLink.invite_token_hash == token_hash, FamilyLink.status == "Pending"))
        if link is None or link.invited_email != member_email:
            return False
        if link.expires_at:
            expiry = link.expires_at.replace(tzinfo=timezone.utc) if link.expires_at.tzinfo is None else link.expires_at
            if expiry <= datetime.now(timezone.utc):
                link.status = "Expired"
                session.commit()
                return False
        link.status = status
        session.commit()
        return True


def remove_family_link(link_id: str, user_id: str) -> bool:
    with SessionLocal() as session:
        link = session.get(FamilyLink, link_id)
        if link is None or user_id not in {link.owner_id, link.member_id}:
            return False
        if link.status == "Pending" and link.owner_id != user_id:
            return False
        link.status = "Revoked" if link.owner_id == user_id and link.status == "Pending" else "Removed"
        session.commit()
        return True


def set_safety_event_read(event_id: str, owner_id: str, is_read: bool) -> bool:
    with SessionLocal() as session:
        event = session.scalar(select(SafetyEvent).where(SafetyEvent.id == event_id, SafetyEvent.owner_id == owner_id, SafetyEvent.event_type == "alert"))
        if event is None:
            return False
        event.is_read = is_read
        session.commit()
        return True


def delete_safety_event(event_id: str, owner_id: str) -> bool:
    with SessionLocal() as session:
        event = session.scalar(select(SafetyEvent).where(SafetyEvent.id == event_id, SafetyEvent.owner_id == owner_id))
        if event is None:
            return False
        session.delete(event)
        session.commit()
        return True


def linked_user_ids(user_id: str) -> list[str]:
    with SessionLocal() as session:
        links = session.scalars(select(FamilyLink).where(FamilyLink.status == "Connected", (FamilyLink.owner_id == user_id) | (FamilyLink.member_id == user_id))).all()
        return list(dict.fromkeys([user_id] + [link.member_id if link.owner_id == user_id else link.owner_id for link in links if link.member_id or link.owner_id]))


def get_user_by_id(user_id: str) -> dict | None:
    with SessionLocal() as session:
        user = session.get(UserAccount, user_id)
        if user is None:
            return None
        return {"id": user.id, "name": user.name, "email": user.email, "role": user.role}


def user_email_exists(email: str) -> bool:
    with SessionLocal() as session:
        return session.scalar(select(UserAccount.id).where(UserAccount.email == email).limit(1)) is not None


def get_user_credentials_by_email(email: str) -> dict | None:
    """Return password verifier fields for backend authentication only."""
    with SessionLocal() as session:
        user = session.scalar(select(UserAccount).where(UserAccount.email == email).limit(1))
        if user is None:
            return None
        return {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": user.role,
            "password_hash": user.password_hash,
            "password_salt": user.password_salt,
        }


def create_user(email: str, name: str, role: str, password_hash: str, password_salt: str, user_id: str) -> dict:
    with SessionLocal() as session:
        user = UserAccount(id=user_id, email=email, name=name, role=role, password_hash=password_hash, password_salt=password_salt)
        session.add(user)
        session.commit()
        return {"id": user.id, "name": user.name, "email": user.email, "role": user.role}


def update_user_profile(user_id: str, name: str, role: str) -> dict | None:
    with SessionLocal() as session:
        user = session.get(UserAccount, user_id)
        if user is None:
            return None
        user.name = name[:100]
        user.role = role if role in {"Parent", "Guardian"} else user.role
        session.commit()
        return {"id": user.id, "name": user.name, "email": user.email, "role": user.role}


def create_auth_session(token_hash: str, user_id: str, expires_at: datetime) -> None:
    with SessionLocal() as session:
        session.add(AuthSession(token_hash=token_hash, user_id=user_id, expires_at=expires_at))
        session.commit()


def get_user_for_session(token_hash: str) -> dict | None:
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        grant = session.scalar(select(AuthSession).where(AuthSession.token_hash == token_hash))
        if grant is None:
            return None
        expiry = grant.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry <= now:
            session.delete(grant)
            session.commit()
            return None
        user = session.get(UserAccount, grant.user_id)
        if user is None:
            return None
        return {"id": user.id, "name": user.name, "email": user.email, "role": user.role}


def revoke_auth_session(token_hash: str) -> None:
    with SessionLocal() as session:
        grant = session.get(AuthSession, token_hash)
        if grant is not None:
            session.delete(grant)
            session.commit()
