"""Data models package.

Re-exports the shared ``db`` handle and every model class so callers can do
``from models import db, User, Scan`` conveniently.
"""

from models.database import db
from models.scan import ActivityLog, Recommendation, Report, Scan
from models.user import User

__all__ = [
    "db",
    "User",
    "Scan",
    "Recommendation",
    "Report",
    "ActivityLog",
]
