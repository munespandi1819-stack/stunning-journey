"""Scanner routes: run scans, list history and view scan details.

Handles both the HTML form flow and a small JSON API. Every scan is persisted
together with its recommendations so history and reports never re-scan.
"""

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required

from forms import ScanForm
from models import Recommendation, Scan, db
from scanner import run_full_scan
from utils.helpers import log_activity
from utils.validators import ValidationError, validate_and_normalize_url

scanner_bp = Blueprint("scanner", __name__)


def _persist_scan(result):
    """Create and store a :class:`Scan` row (plus recommendations)."""
    scan = Scan(
        user_id=current_user.id,
        url=result["url"],
        hostname=result["hostname"],
        https_enabled=result["https_enabled"],
        hsts_enabled=result["hsts_enabled"],
        tls_version=result["tls_version"],
        cipher_suite=result["cipher_suite"],
        cert_issuer=result["cert_issuer"],
        cert_subject=result["cert_subject"],
        cert_expiry=_parse_dt(result["cert_expiry"]),
        cert_valid_from=_parse_dt(result["cert_valid_from"]),
        cert_expired=result["cert_expired"],
        cert_self_signed=result["cert_self_signed"],
        cert_key_type=result["cert_key_type"],
        cert_key_bits=result["cert_key_bits"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        quantum_status=result["quantum_status"],
        migration_priority=result["migration_priority"],
        error=result["error"],
    )
    scan.set_security_headers(result["security_headers"])
    scan.set_raw_findings(result["findings"])

    for rec in result["recommendations"]:
        scan.recommendations.append(
            Recommendation(
                category=rec["category"],
                severity=rec["severity"],
                message=rec["message"],
            )
        )

    db.session.add(scan)
    db.session.commit()
    return scan


def _parse_dt(value):
    """Convert an ISO/datetime value from the scanner into a datetime."""
    if value is None:
        return None
    if hasattr(value, "isoformat") and not isinstance(value, str):
        return value
    from datetime import datetime

    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(
            tzinfo=None
        )
    except ValueError:
        return None


@scanner_bp.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    """Render the scan form and execute a scan on submit."""
    form = ScanForm()
    if form.validate_on_submit():
        try:
            url, hostname = validate_and_normalize_url(form.url.data)
        except ValidationError as exc:
            flash(str(exc), "danger")
            return render_template("scan.html", form=form)

        timeout = current_app.config.get("SCAN_TIMEOUT", 10)
        result = run_full_scan(url, hostname, timeout=timeout)
        scan_row = _persist_scan(result)
        log_activity("scan", f"Scanned {url} (risk={scan_row.risk_score})")
        flash(f"Scan complete for {hostname}.", "success")
        return redirect(url_for("scanner.detail", scan_id=scan_row.id))

    return render_template("scan.html", form=form)


@scanner_bp.route("/api/scan", methods=["POST"])
@login_required
def api_scan():
    """JSON scan endpoint: accepts ``{"url": ...}`` and returns the result."""
    payload = request.get_json(silent=True) or {}
    raw_url = payload.get("url") or request.form.get("url")
    try:
        url, hostname = validate_and_normalize_url(raw_url)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    timeout = current_app.config.get("SCAN_TIMEOUT", 10)
    result = run_full_scan(url, hostname, timeout=timeout)
    scan_row = _persist_scan(result)
    log_activity("scan", f"API scan {url} (risk={scan_row.risk_score})")
    return jsonify(scan_row.to_dict()), 201


@scanner_bp.route("/history")
@login_required
def history():
    """Paginated, searchable, sortable list of the user's scans."""
    search = request.args.get("q", "", type=str).strip()
    sort = request.args.get("sort", "date", type=str)
    order = request.args.get("order", "desc", type=str)
    page = request.args.get("page", 1, type=int)

    query = Scan.query.filter_by(user_id=current_user.id)
    if search:
        query = query.filter(Scan.url.ilike(f"%{search}%"))

    sort_column = {
        "date": Scan.scan_date,
        "risk": Scan.risk_score,
        "url": Scan.url,
        "quantum": Scan.quantum_status,
    }.get(sort, Scan.scan_date)
    sort_column = sort_column.desc() if order == "desc" else sort_column.asc()

    pagination = query.order_by(sort_column).paginate(
        page=page, per_page=10, error_out=False
    )
    return render_template(
        "history.html",
        scans=pagination.items,
        pagination=pagination,
        search=search,
        sort=sort,
        order=order,
    )


@scanner_bp.route("/api/history")
@login_required
def api_history():
    """Return the user's scan history as JSON."""
    scans = (
        Scan.query.filter_by(user_id=current_user.id)
        .order_by(Scan.scan_date.desc())
        .all()
    )
    return jsonify([s.to_dict() for s in scans])


@scanner_bp.route("/scan/<int:scan_id>")
@login_required
def detail(scan_id):
    """Render the detailed result page for a single scan."""
    scan_row = Scan.query.get_or_404(scan_id)
    _authorise(scan_row)
    return render_template("report.html", scan=scan_row)


@scanner_bp.route("/scan/<int:scan_id>/delete", methods=["POST"])
@login_required
def delete(scan_id):
    """Delete a scan owned by the current user."""
    scan_row = Scan.query.get_or_404(scan_id)
    _authorise(scan_row)
    db.session.delete(scan_row)
    db.session.commit()
    log_activity("delete_scan", f"Deleted scan {scan_id}")
    flash("Scan deleted.", "info")
    return redirect(url_for("scanner.history"))


def _authorise(scan_row):
    """Abort with 403 unless the current user owns *scan_row* or is admin."""
    if scan_row.user_id != current_user.id and not current_user.is_admin:
        abort(403)
