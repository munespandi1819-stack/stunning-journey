"""Application configuration.

Centralises all configurable settings for the Quantum Safe Readiness
Checker (QSRC). Values are read from environment variables where sensible
so the same code can run in development and production without edits.
"""

import os
from datetime import timedelta

# Absolute path to the directory that contains this file.
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Directory used by Flask's ``instance`` concept to store the SQLite DB.
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")

# Directory where generated PDF/CSV reports are written.
REPORTS_DIR = os.path.join(BASE_DIR, "reports", "generated")


class Config:
    """Base configuration shared by every environment."""

    # Secret key used to sign the session cookie and CSRF tokens.
    # Always override this in production via the SECRET_KEY env var.
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-change-me-in-production")

    # SQLite database URI. Uses an absolute path so the working directory
    # never affects which database file is opened.
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        "sqlite:///" + os.path.join(INSTANCE_DIR, "database.db"),
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Session / cookie security -------------------------------------
    # Sign cookies, forbid JavaScript access and limit their lifetime so a
    # stolen laptop cannot be used to hijack a session indefinitely.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Only send cookies over HTTPS in production. Controlled by env so local
    # HTTP development still works.
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.environ.get("SESSION_TIMEOUT_MINUTES", "30"))
    )

    # --- CSRF ----------------------------------------------------------
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None  # token valid for the life of the session

    # --- Scanner tuning ------------------------------------------------
    # Network timeout (seconds) applied to every outbound scan connection.
    SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT", "10"))

    # Reports output directory (exposed on the config for blueprint use).
    REPORTS_DIR = REPORTS_DIR

    @staticmethod
    def init_app(app):
        """Ensure runtime directories exist before the app serves traffic."""
        os.makedirs(INSTANCE_DIR, exist_ok=True)
        os.makedirs(REPORTS_DIR, exist_ok=True)


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False
    # Enforce secure cookies in production regardless of env default.
    SESSION_COOKIE_SECURE = True


class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


# Convenience mapping used by the application factory.
config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": DevelopmentConfig,
}
