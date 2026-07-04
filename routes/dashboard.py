"""Dashboard routes.

Renders the main analytics dashboard and exposes a JSON stats endpoint that
the Chart.js front-end polls to draw its graphs.
"""

from flask import Blueprint, jsonify, render_template
from flask_login import current_user, login_required
from sqlalchemy import func

from models import Scan, db

dashboard_bp = Blueprint("dashboard", __name__)


def _compute_stats(user_id):
    """Aggregate scan statistics for *user_id* into a plain dict."""
    base = Scan.query.filter_by(user_id=user_id)

    total = base.count()

    # Risk-level distribution in a single grouped query.
    risk_rows = (
        db.session.query(Scan.risk_level, func.count(Scan.id))
        .filter(Scan.user_id == user_id)
        .group_by(Scan.risk_level)
        .all()
    )
    risk_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for level, count in risk_rows:
        risk_counts[level] = count

    # Quantum status distribution.
    quantum_rows = (
        db.session.query(Scan.quantum_status, func.count(Scan.id))
        .filter(Scan.user_id == user_id)
        .group_by(Scan.quantum_status)
        .all()
    )
    quantum_ready = 0
    quantum_vulnerable = 0
    for status, count in quantum_rows:
        if status == "Quantum Ready":
            quantum_ready += count
        else:
            quantum_vulnerable += count

    return {
        "total": total,
        "high_risk": risk_counts["High"] + risk_counts["Critical"],
        "medium_risk": risk_counts["Medium"],
        "low_risk": risk_counts["Low"],
        "risk_counts": risk_counts,
        "quantum_ready": quantum_ready,
        "quantum_vulnerable": quantum_vulnerable,
    }


@dashboard_bp.route("/")
@dashboard_bp.route("/dashboard")
@login_required
def index():
    """Render the dashboard shell; data is loaded via the stats API."""
    stats = _compute_stats(current_user.id)
    recent = (
        Scan.query.filter_by(user_id=current_user.id)
        .order_by(Scan.scan_date.desc())
        .limit(8)
        .all()
    )
    return render_template("dashboard.html", stats=stats, recent=recent)


@dashboard_bp.route("/api/dashboard/stats")
@login_required
def stats_api():
    """Return dashboard statistics as JSON for Chart.js."""
    stats = _compute_stats(current_user.id)

    recent = (
        Scan.query.filter_by(user_id=current_user.id)
        .order_by(Scan.scan_date.desc())
        .limit(8)
        .all()
    )
    stats["recent"] = [
        {
            "id": s.id,
            "url": s.url,
            "risk_score": s.risk_score,
            "risk_level": s.risk_level,
            "quantum_status": s.quantum_status,
            "scan_date": s.scan_date.strftime("%Y-%m-%d %H:%M") if s.scan_date else "",
        }
        for s in recent
    ]
    return jsonify(stats)
