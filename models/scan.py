"""Scan, Report, Recommendation and ActivityLog models.

These tables capture the full result of a website assessment so that the
dashboard, history view and report generator can all render from persisted
data rather than re-scanning.
"""

import json
from datetime import datetime

from models.database import db


class Scan(db.Model):
    """A single assessment of one website/URL."""

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )

    # Target and timing
    url = db.Column(db.String(500), nullable=False, index=True)
    hostname = db.Column(db.String(255), nullable=True)
    scan_date = db.Column(
        db.DateTime, default=datetime.utcnow, nullable=False, index=True
    )

    # HTTPS / transport findings
    https_enabled = db.Column(db.Boolean, default=False)
    tls_version = db.Column(db.String(20), nullable=True)
    cipher_suite = db.Column(db.String(120), nullable=True)
    hsts_enabled = db.Column(db.Boolean, default=False)

    # Certificate metadata
    cert_issuer = db.Column(db.String(255), nullable=True)
    cert_subject = db.Column(db.String(255), nullable=True)
    cert_expiry = db.Column(db.DateTime, nullable=True)
    cert_valid_from = db.Column(db.DateTime, nullable=True)
    cert_expired = db.Column(db.Boolean, default=False)
    cert_self_signed = db.Column(db.Boolean, default=False)
    cert_key_type = db.Column(db.String(40), nullable=True)  # e.g. RSA / EC
    cert_key_bits = db.Column(db.Integer, nullable=True)

    # Scoring / classification
    risk_score = db.Column(db.Integer, default=0, index=True)
    risk_level = db.Column(db.String(20), default="Low", index=True)
    quantum_status = db.Column(db.String(40), default="Unknown", index=True)
    migration_priority = db.Column(db.String(20), default="Low")

    # Raw structured data (JSON) for headers and detailed findings.
    security_headers = db.Column(db.Text, nullable=True)  # JSON blob
    raw_findings = db.Column(db.Text, nullable=True)  # JSON blob
    error = db.Column(db.Text, nullable=True)

    # Relationships
    recommendations = db.relationship(
        "Recommendation",
        backref="scan",
        lazy=True,
        cascade="all, delete-orphan",
    )
    reports = db.relationship(
        "Report",
        backref="scan",
        lazy=True,
        cascade="all, delete-orphan",
    )

    # --- Serialisation helpers ----------------------------------------
    def get_security_headers(self):
        """Decode the JSON security-headers blob into a dict."""
        if not self.security_headers:
            return {}
        try:
            return json.loads(self.security_headers)
        except (ValueError, TypeError):
            return {}

    def set_security_headers(self, headers):
        self.security_headers = json.dumps(headers or {})

    def get_raw_findings(self):
        if not self.raw_findings:
            return {}
        try:
            return json.loads(self.raw_findings)
        except (ValueError, TypeError):
            return {}

    def set_raw_findings(self, findings):
        self.raw_findings = json.dumps(findings or {}, default=str)

    def to_dict(self):
        """Serialise the scan for API responses and report generation."""
        return {
            "id": self.id,
            "url": self.url,
            "hostname": self.hostname,
            "scan_date": self.scan_date.isoformat() if self.scan_date else None,
            "https_enabled": self.https_enabled,
            "tls_version": self.tls_version,
            "cipher_suite": self.cipher_suite,
            "hsts_enabled": self.hsts_enabled,
            "cert_issuer": self.cert_issuer,
            "cert_subject": self.cert_subject,
            "cert_expiry": self.cert_expiry.isoformat() if self.cert_expiry else None,
            "cert_expired": self.cert_expired,
            "cert_self_signed": self.cert_self_signed,
            "cert_key_type": self.cert_key_type,
            "cert_key_bits": self.cert_key_bits,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "quantum_status": self.quantum_status,
            "migration_priority": self.migration_priority,
            "security_headers": self.get_security_headers(),
            "recommendations": [r.to_dict() for r in self.recommendations],
            "error": self.error,
        }

    def __repr__(self):
        return f"<Scan {self.url} risk={self.risk_score} ({self.risk_level})>"


class Recommendation(db.Model):
    """A single actionable recommendation attached to a scan."""

    __tablename__ = "recommendations"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True
    )
    category = db.Column(db.String(60), nullable=False)  # e.g. HTTPS, TLS, Quantum
    severity = db.Column(db.String(20), nullable=False, default="info")
    message = db.Column(db.String(500), nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
        }

    def __repr__(self):
        return f"<Recommendation {self.category}:{self.severity}>"


class Report(db.Model):
    """A generated report artifact (PDF or CSV) tied to a scan."""

    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scans.id"), nullable=False, index=True
    )
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    report_type = db.Column(db.String(10), nullable=False)  # pdf / csv
    filename = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "report_type": self.report_type,
            "filename": self.filename,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self):
        return f"<Report {self.report_type} for scan {self.scan_id}>"


class ActivityLog(db.Model):
    """Audit trail of noteworthy user actions."""

    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=True, index=True
    )
    action = db.Column(db.String(120), nullable=False)
    detail = db.Column(db.String(500), nullable=True)
    ip_address = db.Column(db.String(60), nullable=True)
    timestamp = db.Column(
        db.DateTime, default=datetime.utcnow, nullable=False, index=True
    )

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "action": self.action,
            "detail": self.detail,
            "ip_address": self.ip_address,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }

    def __repr__(self):
        return f"<ActivityLog {self.action} user={self.user_id}>"
