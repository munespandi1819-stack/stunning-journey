"""X.509 certificate parsing and validation.

Parses the DER certificate captured during the handshake using the
``cryptography`` library and extracts the metadata that drives risk scoring
and quantum-readiness analysis: issuer, subject, validity window, public-key
type/size, self-signed and expiry status.
"""

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID


def analyze_certificate(der_cert, verified, verify_error=None):
    """Parse *der_cert* and return a structured findings dict.

    *verified* comes from a trust-store handshake and is used, together with
    issuer/subject comparison, to decide whether the certificate is
    self-signed or otherwise untrusted.
    """
    result = {
        "parsed": False,
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_until": None,
        "is_expired": False,
        "is_not_yet_valid": False,
        "days_until_expiry": None,
        "self_signed": False,
        "trusted": bool(verified),
        "key_type": None,
        "key_bits": None,
        "signature_algorithm": None,
        "error": None,
    }

    if not der_cert:
        result["error"] = "No certificate was presented by the server."
        return result

    try:
        cert = x509.load_der_x509_certificate(der_cert)
    except ValueError as exc:
        result["error"] = f"Failed to parse certificate: {exc}"
        return result

    result["parsed"] = True
    result["issuer"] = _name_to_str(cert.issuer)
    result["subject"] = _name_to_str(cert.subject)

    # Validity window (timezone-aware UTC comparisons).
    not_before = _as_utc(cert.not_valid_before_utc)
    not_after = _as_utc(cert.not_valid_after_utc)
    now = datetime.now(timezone.utc)
    result["valid_from"] = not_before
    result["valid_until"] = not_after
    result["is_expired"] = now > not_after
    result["is_not_yet_valid"] = now < not_before
    result["days_until_expiry"] = (not_after - now).days

    # Self-signed detection: issuer == subject and/or the trust store rejected
    # the chain with a self-signed error.
    same_issuer_subject = cert.issuer == cert.subject
    self_signed_error = bool(
        verify_error and "self" in verify_error.lower() and "signed" in verify_error.lower()
    )
    result["self_signed"] = same_issuer_subject or self_signed_error

    # Public key type and strength.
    key_type, key_bits = _describe_public_key(cert.public_key())
    result["key_type"] = key_type
    result["key_bits"] = key_bits

    try:
        result["signature_algorithm"] = cert.signature_algorithm_oid._name
    except AttributeError:
        result["signature_algorithm"] = str(cert.signature_algorithm_oid)

    return result


def _describe_public_key(public_key):
    """Return a ``(type, bits)`` description of *public_key*."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.curve.key_size
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    return "Unknown", None


def _name_to_str(name):
    """Render an X.509 Name, preferring the common name."""
    try:
        cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cn:
            return cn[0].value
    except (IndexError, ValueError):
        pass
    return name.rfc4514_string()


def _as_utc(value):
    """Ensure a datetime is timezone-aware in UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
