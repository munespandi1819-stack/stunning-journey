"""Miscellaneous helper functions shared across the application."""

from datetime import datetime
from functools import wraps

from flask import abort, request
from flask_login import current_user

from models import ActivityLog, db


def admin_required(view):
    """Decorator that restricts a view to authenticated admin users.

    Returns 401 for anonymous users and 403 for authenticated non-admins.
    """

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            abort(401)
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def log_activity(action, detail=None, user=None):
    """Persist an audit-trail entry.

    Falls back to the authenticated ``current_user`` when *user* is omitted.
    Failures are swallowed so that logging never breaks the primary request.
    """
    try:
        if user is None and current_user.is_authenticated:
            user = current_user
        entry = ActivityLog(
            user_id=user.id if user else None,
            action=action,
            detail=detail,
            ip_address=_client_ip(),
            timestamp=datetime.utcnow(),
        )
        db.session.add(entry)
        db.session.commit()
    except Exception:  # noqa: BLE001 - logging must never raise
        db.session.rollback()


def _client_ip():
    """Best-effort extraction of the client IP, honouring a proxy header."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def risk_level_from_score(score):
    """Map a 0-100 numeric risk score to a categorical level."""
    if score <= 25:
        return "Low"
    if score <= 50:
        return "Medium"
    if score <= 75:
        return "High"
    return "Critical"


def risk_badge_class(level):
    """Return the Bootstrap contextual class for a risk level."""
    return {
        "Low": "success",
        "Medium": "warning",
        "High": "danger",
        "Critical": "dark",
    }.get(level, "secondary")


def quantum_badge_class(status):
    """Return the Bootstrap contextual class for a quantum status."""
    return {
        "Quantum Ready": "success",
        "Not Quantum Ready": "danger",
        "Partially Ready": "warning",
    }.get(status, "secondary")


def format_datetime(value, fmt="%Y-%m-%d %H:%M UTC"):
    """Safely format a datetime for display in templates."""
    if not value:
        return "N/A"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    return value.strftime(fmt)
