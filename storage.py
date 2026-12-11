import json
import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, create_engine, func, inspect, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./rakshak.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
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
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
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


Base.metadata.create_all(engine)
with engine.begin() as connection:
    existing_columns = {column["name"] for column in inspect(engine).get_columns("safety_events")}
    if "owner_id" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN owner_id VARCHAR(100)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_safety_events_owner_id ON safety_events (owner_id)"))
    if "severity" not in existing_columns:
        connection.execute(text("ALTER TABLE safety_events ADD COLUMN severity VARCHAR(24)"))


def record_safety_event(event_type: str, result: dict, owner_id: str) -> dict:
    findings = result.get("findings", [])
    safe_findings = [{
        "code": str(item.get("code", "indicator"))[:80],
        "title": str(item.get("title", "Indicator"))[:180],
        "explanation": str(item.get("explanation", ""))[:700],
        "severity": str(item.get("severity", "info"))[:20],
        "points": max(0, min(100, int(item.get("points", 0)))),
    } for item in findings[:20]]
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
        explanation=str(result.get("explanation", ""))[:2000],
    )
    with SessionLocal() as session:
        session.add(event)
        session.commit()
        session.refresh(event)
    return serialize_event(event)


def serialize_event(event: SafetyEvent) -> dict:
    return {
        "id": event.id,
        "event_type": event.event_type,
        "title": event.title,
        "risk_score": event.risk_score,
        "risk_level": event.risk_level,
        "risk_tier": event.risk_tier,
        "severity": event.severity,
        "findings": json.loads(event.findings_json),
        "explanation": event.explanation,
        "timestamp": event.created_at.isoformat(),
    }


def list_safety_events(owner_id: str, limit: int = 100) -> list[dict]:
    safe_limit = max(1, min(200, limit))
    with SessionLocal() as session:
        events = session.scalars(select(SafetyEvent).where(SafetyEvent.owner_id == owner_id).order_by(SafetyEvent.created_at.desc()).limit(safe_limit)).all()
        return [serialize_event(event) for event in events]


def get_analytics(owner_id: str) -> dict:
    with SessionLocal() as session:
        query = select(SafetyEvent).where(SafetyEvent.owner_id == owner_id, SafetyEvent.event_type != "alert")
        total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = session.execute(select(SafetyEvent.risk_level, func.count()).where(SafetyEvent.owner_id == owner_id, SafetyEvent.event_type != "alert").group_by(SafetyEvent.risk_level)).all()
        counts = {level: count for level, count in rows}
        return {
            "total_scans": total,
            "dangerous": counts.get("Dangerous", 0),
            "suspicious": counts.get("Suspicious", 0),
            "safe": counts.get("Safe", 0),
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


def create_family_invitation(owner_id: str, invited_email: str, invited_name: str, token_hash: str) -> dict:
    with SessionLocal() as session:
        link = FamilyLink(owner_id=owner_id, invited_email=invited_email, invited_name=invited_name, invite_token_hash=token_hash)
        session.add(link)
        session.commit()
        session.refresh(link)
        return {"id": link.id, "email": link.invited_email, "name": link.invited_name, "role": link.role, "status": link.status, "created_at": link.created_at.isoformat()}


def accept_family_invitation(token_hash: str, member_id: str, member_email: str) -> dict | None:
    with SessionLocal() as session:
        link = session.scalar(select(FamilyLink).where(FamilyLink.invite_token_hash == token_hash, FamilyLink.status == "Pending"))
        if link is None or link.invited_email != member_email:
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
            result.append({"id": link.id, "name": other.name if other else link.invited_name, "email": other.email if other else link.invited_email, "role": link.role, "status": link.status, "is_owner": link.owner_id == user_id})
        return result


def linked_user_ids(user_id: str) -> list[str]:
    with SessionLocal() as session:
        links = session.scalars(select(FamilyLink).where(FamilyLink.status == "Connected", (FamilyLink.owner_id == user_id) | (FamilyLink.member_id == user_id))).all()
        return list(dict.fromkeys([user_id] + [link.member_id if link.owner_id == user_id else link.owner_id for link in links if link.member_id or link.owner_id]))


def get_user_by_email(email: str) -> dict | None:
    with SessionLocal() as session:
        user = session.scalar(select(UserAccount).where(UserAccount.email == email))
        if user is None:
            return None
        return {"id": user.id, "name": user.name, "email": user.email, "role": user.role, "password_hash": user.password_hash, "salt": user.password_salt}


def create_user(email: str, name: str, role: str, password_hash: str, password_salt: str, user_id: str) -> dict:
    with SessionLocal() as session:
        user = UserAccount(id=user_id, email=email, name=name, role=role, password_hash=password_hash, password_salt=password_salt)
        session.add(user)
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
