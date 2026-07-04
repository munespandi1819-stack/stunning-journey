"""Blueprints package.

Each module exposes a Flask ``Blueprint`` that the application factory
registers. Importing them here lets ``app.py`` do a single import.
"""

from routes.admin import admin_bp
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.report import report_bp
from routes.scanner import scanner_bp

__all__ = [
    "auth_bp",
    "dashboard_bp",
    "scanner_bp",
    "report_bp",
    "admin_bp",
]
