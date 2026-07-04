"""Admin panel routes.

All views are gated behind :func:`~utils.helpers.admin_required`. The admin can
review users, delete accounts, inspect reports and monitor recent scans and
activity across the whole platform.
"""

from flask import Blueprint, flash, redirect, render_template, url_for
from flask_login import current_user
from sqlalchemy import func

from models import ActivityLog, Report, Scan, User, db
from utils.helpers import admin_required, log_activity

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/admin")
@admin_required
def index():
    """Render the admin dashboard with platform-wide statistics."""
    stats = {
        "user_count": User.query.count(),
        "scan_count": Scan.query.count(),
        "report_count": Report.query.count(),
        "admin_count": User.query.filter_by(role="admin").count(),
    }

    # Risk distribution across every scan on the platform.
    risk_rows = (
        db.session.query(Scan.risk_level, func.count(Scan.id))
        .group_by(Scan.risk_level)
        .all()
    )
    risk_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for level, count in risk_rows:
        risk_counts[level] = count

    users = User.query.order_by(User.created_at.desc()).all()
    recent_scans = Scan.query.order_by(Scan.scan_date.desc()).limit(15).all()
    recent_activity = (
        ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(20).all()
    )

    return render_template(
        "admin.html",
        stats=stats,
        risk_counts=risk_counts,
        users=users,
        recent_scans=recent_scans,
        recent_activity=recent_activity,
    )


@admin_bp.route("/admin/user/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    """Delete a user account (and, by cascade, their scans/logs)."""
    if user_id == current_user.id:
        flash("You cannot delete your own account while signed in.", "warning")
        return redirect(url_for("admin.index"))

    user = User.query.get_or_404(user_id)

    # Refuse to remove the last remaining administrator.
    if user.is_admin and User.query.filter_by(role="admin").count() <= 1:
        flash("Cannot delete the last administrator.", "warning")
        return redirect(url_for("admin.index"))

    username = user.username
    db.session.delete(user)
    db.session.commit()
    log_activity("admin_delete_user", f"Deleted user {username}")
    flash(f"User '{username}' deleted.", "info")
    return redirect(url_for("admin.index"))


@admin_bp.route("/admin/user/<int:user_id>/toggle-role", methods=["POST"])
@admin_required
def toggle_role(user_id):
    """Promote/demote a user between the ``user`` and ``admin`` roles."""
    user = User.query.get_or_404(user_id)

    if user.is_admin and User.query.filter_by(role="admin").count() <= 1:
        flash("Cannot demote the last administrator.", "warning")
        return redirect(url_for("admin.index"))

    user.role = "user" if user.is_admin else "admin"
    db.session.commit()
    log_activity("admin_toggle_role", f"{user.username} -> {user.role}")
    flash(f"{user.username} is now {user.role}.", "success")
    return redirect(url_for("admin.index"))
