"""Weighted cyber-risk scoring engine.

Combines the individual findings into a single 0-100 risk score. Each rule
contributes a fixed weight when triggered; the total is capped at 100 and
mapped to a categorical level (Low / Medium / High / Critical).
"""

# Rule weights. Kept in one place so the scoring policy is easy to audit.
WEIGHTS = {
    "no_https": 40,
    "expired_cert": 20,
    "self_signed": 15,
    "weak_tls": 20,
    "weak_cipher": 15,
    "no_hsts": 10,
    "missing_headers": 10,
    "weak_key": 15,
    "cert_expiring_soon": 5,
    "not_trusted": 10,
}

# Thresholds for categorising the final score.
LEVEL_THRESHOLDS = [
    (25, "Low"),
    (50, "Medium"),
    (75, "High"),
    (100, "Critical"),
]


def calculate_risk(https_findings, tls_findings, cipher_findings, cert_findings):
    """Compute the risk score and return a structured breakdown.

    Returns a dict with the numeric ``score``, categorical ``level`` and a
    ``breakdown`` list documenting every rule that fired (with its weight),
    which the report generator renders for transparency.
    """
    score = 0
    breakdown = []

    def add(condition, key, description):
        nonlocal score
        if condition:
            weight = WEIGHTS[key]
            score += weight
            breakdown.append(
                {"rule": key, "weight": weight, "description": description}
            )

    https_enabled = https_findings.get("https_enabled")

    add(not https_enabled, "no_https", "Site does not enforce HTTPS.")
    add(cert_findings.get("is_expired"), "expired_cert", "TLS certificate has expired.")
    add(
        cert_findings.get("self_signed"),
        "self_signed",
        "Certificate is self-signed.",
    )
    add(
        not cert_findings.get("self_signed") and not cert_findings.get("trusted"),
        "not_trusted",
        "Certificate chain is not trusted by default roots.",
    )
    add(
        tls_findings.get("uses_weak_protocol"),
        "weak_tls",
        "Weak/deprecated TLS protocol versions are enabled.",
    )
    add(
        cipher_findings.get("is_weak"),
        "weak_cipher",
        "A weak cipher suite is in use.",
    )
    add(
        https_enabled and not https_findings.get("hsts_enabled"),
        "no_hsts",
        "HSTS header is missing.",
    )
    add(
        bool(https_findings.get("missing_headers")),
        "missing_headers",
        "One or more security headers are missing.",
    )
    add(
        _weak_key(cert_findings),
        "weak_key",
        "Public key is smaller than the recommended minimum.",
    )
    days = cert_findings.get("days_until_expiry")
    add(
        isinstance(days, int) and 0 <= days <= 15,
        "cert_expiring_soon",
        "Certificate expires within 15 days.",
    )

    # Cap the score at 100 so the level mapping stays well-defined.
    score = min(score, 100)
    level = _score_to_level(score)

    return {"score": score, "level": level, "breakdown": breakdown}


def _weak_key(cert_findings):
    """Return True when the public key is below modern minimums."""
    key_type = (cert_findings.get("key_type") or "").upper()
    bits = cert_findings.get("key_bits")
    if not isinstance(bits, int):
        return False
    if key_type == "RSA" and bits < 2048:
        return True
    if key_type in {"EC", "ECDSA"} and bits < 256:
        return True
    if key_type == "DSA" and bits < 2048:
        return True
    return False


def _score_to_level(score):
    for threshold, level in LEVEL_THRESHOLDS:
        if score <= threshold:
            return level
    return "Critical"
