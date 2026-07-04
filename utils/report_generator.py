"""PDF and CSV report generation.

Turns a persisted :class:`~models.scan.Scan` into downloadable artefacts. PDF
output uses ReportLab's high-level Platypus API; CSV uses the standard
library. Generated files are written into the configured reports directory and
their filenames returned to the caller for persistence/serving.
"""

import csv
import io
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Colour used for risk levels in the PDF summary.
_RISK_COLORS = {
    "Low": colors.HexColor("#1a9850"),
    "Medium": colors.HexColor("#f9a825"),
    "High": colors.HexColor("#e53935"),
    "Critical": colors.HexColor("#6a1b9a"),
}


def _timestamp():
    return datetime.utcnow().strftime("%Y%m%d_%H%M%S")


def generate_csv(scan, reports_dir):
    """Write a CSV summary of *scan* and return the filename."""
    os.makedirs(reports_dir, exist_ok=True)
    filename = f"scan_{scan.id}_{_timestamp()}.csv"
    path = os.path.join(reports_dir, filename)

    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["Field", "Value"])
        rows = [
            ("URL", scan.url),
            ("Hostname", scan.hostname),
            ("Scan Date", scan.scan_date),
            ("HTTPS Enabled", scan.https_enabled),
            ("TLS Version", scan.tls_version),
            ("Cipher Suite", scan.cipher_suite),
            ("HSTS Enabled", scan.hsts_enabled),
            ("Certificate Issuer", scan.cert_issuer),
            ("Certificate Subject", scan.cert_subject),
            ("Certificate Expiry", scan.cert_expiry),
            ("Certificate Expired", scan.cert_expired),
            ("Self-Signed", scan.cert_self_signed),
            ("Key Type", scan.cert_key_type),
            ("Key Bits", scan.cert_key_bits),
            ("Risk Score", scan.risk_score),
            ("Risk Level", scan.risk_level),
            ("Quantum Status", scan.quantum_status),
            ("Migration Priority", scan.migration_priority),
        ]
        for field, value in rows:
            writer.writerow([field, value])

        writer.writerow([])
        writer.writerow(["Recommendation Category", "Severity", "Message"])
        for rec in scan.recommendations:
            writer.writerow([rec.category, rec.severity, rec.message])

    return filename


def generate_csv_bytes(scan):
    """Return CSV content for *scan* as an in-memory bytes buffer."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Field", "Value"])
    writer.writerow(["URL", scan.url])
    writer.writerow(["Risk Score", scan.risk_score])
    writer.writerow(["Risk Level", scan.risk_level])
    writer.writerow(["Quantum Status", scan.quantum_status])
    return io.BytesIO(buffer.getvalue().encode("utf-8"))


def generate_pdf(scan, reports_dir):
    """Render a full PDF report for *scan* and return the filename."""
    os.makedirs(reports_dir, exist_ok=True)
    filename = f"scan_{scan.id}_{_timestamp()}.pdf"
    path = os.path.join(reports_dir, filename)

    doc = SimpleDocTemplate(
        path,
        pagesize=A4,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        title=f"QSRC Report - {scan.url}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "QSRCTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#0d47a1"),
        fontSize=20,
    )
    heading_style = ParagraphStyle(
        "QSRCHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0d47a1"),
    )
    normal = styles["Normal"]

    story = []
    story.append(Paragraph("Quantum Safe Readiness Report", title_style))
    story.append(Spacer(1, 4 * mm))
    story.append(
        Paragraph(
            f"Target: <b>{scan.url}</b><br/>"
            f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
            normal,
        )
    )
    story.append(Spacer(1, 6 * mm))

    # --- Executive summary --------------------------------------------
    story.append(Paragraph("Executive Summary", heading_style))
    risk_color = _RISK_COLORS.get(scan.risk_level, colors.grey)
    summary = (
        f"The target scored <b>{scan.risk_score}/100</b>, classified as "
        f"<font color='{risk_color.hexval()}'><b>{scan.risk_level}</b></font> risk. "
        f"Quantum readiness is assessed as <b>{scan.quantum_status}</b> with a "
        f"<b>{scan.migration_priority}</b> migration priority."
    )
    story.append(Paragraph(summary, normal))
    story.append(Spacer(1, 6 * mm))

    # --- Scan results table -------------------------------------------
    story.append(Paragraph("Scan Results", heading_style))
    data = [
        ["Attribute", "Value"],
        ["HTTPS Enabled", _yn(scan.https_enabled)],
        ["TLS Version", scan.tls_version or "N/A"],
        ["Cipher Suite", scan.cipher_suite or "N/A"],
        ["HSTS Enabled", _yn(scan.hsts_enabled)],
        ["Certificate Issuer", _short(scan.cert_issuer)],
        ["Certificate Subject", _short(scan.cert_subject)],
        [
            "Certificate Expiry",
            scan.cert_expiry.strftime("%Y-%m-%d") if scan.cert_expiry else "N/A",
        ],
        ["Certificate Expired", _yn(scan.cert_expired)],
        ["Self-Signed", _yn(scan.cert_self_signed)],
        [
            "Public Key",
            f"{scan.cert_key_type or 'N/A'} "
            f"{('(' + str(scan.cert_key_bits) + ' bits)') if scan.cert_key_bits else ''}",
        ],
    ]
    table = Table(data, colWidths=[60 * mm, 100 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d47a1")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f4ff")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 6 * mm))

    # --- Recommendations ----------------------------------------------
    story.append(Paragraph("Recommendations", heading_style))
    if scan.recommendations:
        rec_data = [["Category", "Severity", "Recommendation"]]
        for rec in scan.recommendations:
            rec_data.append([rec.category, rec.severity.title(), Paragraph(rec.message, normal)])
        rec_table = Table(rec_data, colWidths=[28 * mm, 24 * mm, 108 * mm])
        rec_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d47a1")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                ]
            )
        )
        story.append(rec_table)
    else:
        story.append(Paragraph("No recommendations were generated.", normal))

    story.append(Spacer(1, 10 * mm))
    story.append(
        Paragraph(
            "<font size=8 color='grey'>Generated by Quantum Safe Readiness "
            "Checker (QSRC). This report is advisory and reflects the state of "
            "the target at scan time.</font>",
            normal,
        )
    )

    doc.build(story)
    return filename


def _yn(value):
    return "Yes" if value else "No"


def _short(value, length=60):
    if not value:
        return "N/A"
    return value if len(value) <= length else value[: length - 1] + "\u2026"
