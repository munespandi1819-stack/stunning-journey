"""User model and role handling.

Passwords are never stored in plain text; only a salted PBKDF2 hash produced
by Werkzeug is persisted. The model integrates with Flask-Login through the
``UserMixin`` mixin.
"""

from datetime import datetime

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from models.database import db


class User(UserMixin, db.Model):
    """An application account.

    Roles are represented as a simple string column (``user`` or ``admin``)
    which keeps the schema small while still supporting the admin panel.
    """

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)

    # A user owns many scans; deleting the user cascades to their scans.
    scans = db.relationship(
        "Scan",
        backref="user",
        lazy=True,
        cascade="all, delete-orphan",
    )
    activity_logs = db.relationship(
        "ActivityLog",
        backref="user",
        lazy=True,
        cascade="all, delete-orphan",
    )

    # --- Password helpers ---------------------------------------------
    def set_password(self, password):
        """Hash and store ``password`` using PBKDF2-SHA256."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        """Return ``True`` when ``password`` matches the stored hash."""
        return check_password_hash(self.password_hash, password)

    # --- Convenience --------------------------------------------------
    @property
    def is_admin(self):
        """True when the account has the administrator role."""
        return self.role == "admin"

    def to_dict(self):
        """Serialise safe (non-secret) fields for API responses."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "scan_count": len(self.scans),
        }

    def __repr__(self):
        return f"<User {self.username} ({self.role})>"
