"""Scan orchestration.

Runs every checker in sequence and assembles a single, flat result dictionary
that the routes layer can persist directly to the :class:`~models.scan.Scan`
model. Keeping orchestration separate from persistence keeps the scanner
package free of any Flask/database dependencies and therefore easy to test.
"""

from urllib.parse import urlparse

from scanner import (
    certificate_checker,
    cipher_checker,
    https_checker,
    quantum_checker,
    risk_engine,
    recommendation_engine,
    ssl_checker,
    tls_checker,
)


def run_full_scan(url, hostname, timeout=10):
    """Execute a complete assessment of *url* and return a result dict.

    The returned structure contains both a top-level summary (suitable for the
    ``Scan`` columns) and the nested ``findings``/``recommendations`` used by
    reports and the detail view. Network errors are captured rather than
    raised so a single unreachable host never crashes the request.
    """
    parsed = urlparse(url)
    port = parsed.port or 443

    # --- 1. HTTPS + security headers ----------------------------------
    https_findings = https_checker.check_https(url, hostname, timeout=timeout)

    # --- 2. TLS handshake (single connection) -------------------------
    conn = ssl_checker.establish_tls_connection(hostname, port=port, timeout=timeout)

    # --- 3. Trust verification (separate verified handshake) ----------
    verified, verify_error = ssl_checker.get_certificate_with_verification(
        hostname, port=port, timeout=timeout
    )

    # --- 4. Certificate parsing ---------------------------------------
    cert_findings = certificate_checker.analyze_certificate(
        conn.get("der_cert"), verified, verify_error
    )

    # --- 5. TLS version analysis --------------------------------------
    tls_findings = tls_checker.analyze_tls(
        hostname, conn.get("tls_version"), port=port, timeout=timeout
    )

    # --- 6. Cipher analysis -------------------------------------------
    cipher_findings = cipher_checker.analyze_cipher(
        conn.get("cipher_name"), conn.get("cipher_bits")
    )

    # --- 7. Quantum readiness -----------------------------------------
    quantum_findings = quantum_checker.analyze_quantum_readiness(
        cert_findings, tls_findings, cipher_findings
    )

    # --- 8. Risk scoring ----------------------------------------------
    risk = risk_engine.calculate_risk(
        https_findings, tls_findings, cipher_findings, cert_findings
    )

    # --- 9. Recommendations -------------------------------------------
    recommendations = recommendation_engine.generate_recommendations(
        https_findings, tls_findings, cipher_findings, cert_findings, quantum_findings
    )

    # Surface the most relevant connection error (if any) for the UI.
    error = conn.get("error") or https_findings.get("error")
    # A pure HTTPS-header failure is not fatal if the TLS handshake worked.
    if conn.get("connected"):
        error = None

    return {
        "url": url,
        "hostname": hostname,
        "https_enabled": https_findings.get("https_enabled", False),
        "hsts_enabled": https_findings.get("hsts_enabled", False),
        "tls_version": conn.get("tls_version"),
        "cipher_suite": conn.get("cipher_name"),
        "cert_issuer": cert_findings.get("issuer"),
        "cert_subject": cert_findings.get("subject"),
        "cert_expiry": cert_findings.get("valid_until"),
        "cert_valid_from": cert_findings.get("valid_from"),
        "cert_expired": cert_findings.get("is_expired", False),
        "cert_self_signed": cert_findings.get("self_signed", False),
        "cert_key_type": cert_findings.get("key_type"),
        "cert_key_bits": cert_findings.get("key_bits"),
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "quantum_status": quantum_findings["status"],
        "migration_priority": quantum_findings["migration_priority"],
        "security_headers": https_findings.get("security_headers", {}),
        "recommendations": recommendations,
        "error": error,
        "findings": {
            "https": https_findings,
            "tls": tls_findings,
            "cipher": cipher_findings,
            "certificate": _serialise_cert(cert_findings),
            "quantum": quantum_findings,
            "risk": risk,
        },
    }


def _serialise_cert(cert_findings):
    """Convert datetime fields in cert findings to ISO strings for JSON."""
    out = dict(cert_findings)
    for key in ("valid_from", "valid_until"):
        value = out.get(key)
        if value is not None and hasattr(value, "isoformat"):
            out[key] = value.isoformat()
    return out
