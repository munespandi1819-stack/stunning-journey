"""Report routes: generate and download PDF/CSV reports."""

import os

from flask import Blueprint, abort, current_app, send_file
from flask_login import current_user, login_required

from models import Report, Scan, db
from utils.helpers import log_activity
from utils.report_generator import generate_csv, generate_pdf

report_bp = Blueprint("report", __name__)


def _authorise(scan_row):
    if scan_row.user_id != current_user.id and not current_user.is_admin:
        abort(403)


def _reports_dir():
    return current_app.config["REPORTS_DIR"]


@report_bp.route("/report/<int:scan_id>/pdf")
@login_required
def download_pdf(scan_id):
    """Generate (if needed) and stream a PDF report for *scan_id*."""
    scan_row = Scan.query.get_or_404(scan_id)
    _authorise(scan_row)

    filename = generate_pdf(scan_row, _reports_dir())
    _record_report(scan_row, "pdf", filename)
    log_activity("report_pdf", f"PDF report for scan {scan_id}")

    path = os.path.join(_reports_dir(), filename)
    return send_file(
        path,
        as_attachment=True,
        download_name=f"qsrc_report_{scan_id}.pdf",
        mimetype="application/pdf",
    )


@report_bp.route("/report/<int:scan_id>/csv")
@login_required
def download_csv(scan_id):
    """Generate (if needed) and stream a CSV report for *scan_id*."""
    scan_row = Scan.query.get_or_404(scan_id)
    _authorise(scan_row)

    filename = generate_csv(scan_row, _reports_dir())
    _record_report(scan_row, "csv", filename)
    log_activity("report_csv", f"CSV report for scan {scan_id}")

    path = os.path.join(_reports_dir(), filename)
    return send_file(
        path,
        as_attachment=True,
        download_name=f"qsrc_report_{scan_id}.csv",
        mimetype="text/csv",
    )


def _record_report(scan_row, report_type, filename):
    """Persist a :class:`Report` row for auditing/admin views."""
    report = Report(
        scan_id=scan_row.id,
        user_id=current_user.id,
        report_type=report_type,
        filename=filename,
    )
    db.session.add(report)
    db.session.commit()
