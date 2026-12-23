"""SQLAlchemy ORM models for ApiRift operators, scans, endpoints, and findings."""

from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from core.db import db


def _utcnow() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """Registered ApiRift operator account (tool user, not target-app session)."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False, default="")
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    role = db.Column(db.String(40), nullable=False, default="AppSec")
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    scans = db.relationship(
        "Scan",
        back_populates="user",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def set_password(self, password: str) -> None:
        """Hash and store the operator passphrase securely."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """Verify a plaintext passphrase against the stored hash."""
        if not self.password_hash or not password:
            return False
        return check_password_hash(self.password_hash, password)

    @property
    def display_name(self) -> str:
        """Return the preferred human-readable operator name."""
        return self.full_name or self.username

    @property
    def initials(self) -> str:
        """Return up to two uppercase initials for the top-bar avatar."""
        parts = [part for part in self.display_name.strip().split() if part]
        if len(parts) >= 2:
            return f"{parts[0][0]}{parts[1][0]}".upper()
        if parts:
            return parts[0][:2].upper()
        return "OP"

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r}>"


class Scan(db.Model):
    """Represents a discovery, BOLA/IDOR, or fuzzing scan run."""

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    target_name = db.Column(db.String(160), nullable=False)
    target_url = db.Column(db.String(512), nullable=False)
    scan_type = db.Column(db.String(40), nullable=False, default="bola")
    status = db.Column(db.String(32), nullable=False, default="pending")
    progress_pct = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="scans")
    endpoints = db.relationship(
        "Endpoint",
        back_populates="scan",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    findings = db.relationship(
        "Finding",
        back_populates="scan",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Scan id={self.id} target_url={self.target_url!r} status={self.status!r}>"


class Endpoint(db.Model):
    """Discovered API endpoint associated with a scan."""

    __tablename__ = "endpoints"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)
    method = db.Column(db.String(16), nullable=False, default="GET")
    path = db.Column(db.String(512), nullable=False)
    full_url = db.Column(db.String(1024), nullable=False)
    source = db.Column(db.String(40), nullable=False, default="zap_spider")
    has_object_id = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    scan = db.relationship("Scan", back_populates="endpoints")
    findings = db.relationship(
        "Finding",
        back_populates="endpoint",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Endpoint id={self.id} {self.method} {self.path!r}>"


class Finding(db.Model):
    """Authorization vulnerability finding detected during a scan."""

    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True)
    endpoint_id = db.Column(db.Integer, db.ForeignKey("endpoints.id"), nullable=True, index=True)
    vuln_type = db.Column(db.String(40), nullable=False, default="BOLA")
    severity = db.Column(db.String(20), nullable=False, default="HIGH")
    confidence = db.Column(db.String(32), nullable=False, default="Inconclusive")
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    evidence_summary = db.Column(db.Text, nullable=False, default="")
    user_a_status = db.Column(db.Integer, nullable=True)
    user_b_status = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)

    scan = db.relationship("Scan", back_populates="findings")
    endpoint = db.relationship("Endpoint", back_populates="findings")

    def __repr__(self) -> str:
        return f"<Finding id={self.id} vuln_type={self.vuln_type!r} confidence={self.confidence!r}>"
