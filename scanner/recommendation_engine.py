"""Recommendation engine.

Translates raw findings into prioritised, human-readable remediation advice.
Each recommendation carries a category and severity so the UI can group and
colour them consistently.
"""

# Severity ordering used when sorting recommendations for display.
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def generate_recommendations(
    https_findings, tls_findings, cipher_findings, cert_findings, quantum_findings
):
    """Return a sorted list of recommendation dicts.

    Every entry has ``category``, ``severity`` and ``message`` keys and is
    ordered from most to least severe.
    """
    recs = []

    def add(category, severity, message):
        recs.append(
            {"category": category, "severity": severity, "message": message}
        )

    # --- HTTPS --------------------------------------------------------
    if not https_findings.get("https_enabled"):
        add("HTTPS", "critical", "Enable HTTPS and redirect all HTTP traffic to it.")
    if https_findings.get("https_enabled") and not https_findings.get("hsts_enabled"):
        add(
            "Headers",
            "medium",
            "Add a Strict-Transport-Security (HSTS) header to enforce HTTPS.",
        )
    for missing in https_findings.get("missing_headers", []):
        add(
            "Headers",
            "low",
            f"Add the {missing['header']} header ({missing['description']}).",
        )

    # --- Certificate --------------------------------------------------
    if cert_findings.get("is_expired"):
        add("Certificate", "critical", "Renew the expired TLS certificate immediately.")
    if cert_findings.get("self_signed"):
        add(
            "Certificate",
            "high",
            "Replace the self-signed certificate with one from a trusted CA.",
        )
    days = cert_findings.get("days_until_expiry")
    if isinstance(days, int) and 0 <= days <= 15:
        add(
            "Certificate",
            "medium",
            f"Certificate expires in {days} day(s); schedule renewal now.",
        )
    if not cert_findings.get("self_signed") and not cert_findings.get("trusted"):
        add(
            "Certificate",
            "high",
            "Fix the certificate chain so it validates against trusted roots.",
        )

    # --- TLS versions -------------------------------------------------
    for weak in tls_findings.get("weak_versions", []):
        add("TLS", "high", f"Disable {weak}; upgrade clients/servers to TLS 1.3.")
    if not tls_findings.get("supports_tls13"):
        add("TLS", "medium", "Enable TLS 1.3 for stronger, faster connections.")

    # --- Ciphers ------------------------------------------------------
    if cipher_findings.get("is_weak"):
        for reason in cipher_findings.get("weak_reasons", []):
            add("Cipher", "high", f"Use stronger cipher suites: {reason}")
    if cipher_findings.get("cipher_name") and not cipher_findings.get("forward_secrecy"):
        add(
            "Cipher",
            "medium",
            "Prefer ECDHE/DHE cipher suites to gain forward secrecy.",
        )

    # --- Key strength -------------------------------------------------
    key_type = (cert_findings.get("key_type") or "").upper()
    bits = cert_findings.get("key_bits")
    if key_type == "RSA" and isinstance(bits, int) and bits < 2048:
        add("Key", "high", "Reissue the certificate with at least a 2048-bit RSA key.")

    # --- Quantum ------------------------------------------------------
    if not quantum_findings.get("quantum_ready"):
        priority = quantum_findings.get("migration_priority", "Medium")
        severity = "high" if priority == "High" else "medium"
        add(
            "Quantum",
            severity,
            "Plan migration to post-quantum cryptography (e.g. ML-KEM/ML-DSA or "
            "hybrid TLS key exchange) for long-term protection.",
        )

    if not recs:
        add("General", "info", "No significant issues were detected. Keep monitoring.")

    recs.sort(key=lambda r: _SEVERITY_ORDER.get(r["severity"], 99))
    return recs
