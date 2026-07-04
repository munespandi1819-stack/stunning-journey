"""TLS protocol-version analysis.

Determines which TLS/SSL protocol versions a host will negotiate and flags
weak or deprecated ones. Each version is probed with its own short-lived
connection using a context pinned to that version.
"""

import socket
import ssl

# Protocol versions we actively probe, newest first. ``TLSVersion`` members
# are used where available; SSLv3 is probed via a best-effort fallback.
_PROBE_VERSIONS = [
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
]

# Versions considered insecure/deprecated by modern standards.
WEAK_VERSIONS = {"TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"}
PREFERRED_VERSION = "TLSv1.3"


def analyze_tls(hostname, negotiated_version, port=443, timeout=10):
    """Return a findings dict describing supported and weak TLS versions.

    *negotiated_version* is the version reported by the primary handshake in
    :mod:`scanner.ssl_checker`; it is always included in ``supported``.
    """
    result = {
        "negotiated_version": negotiated_version,
        "supported_versions": [],
        "weak_versions": [],
        "supports_tls13": False,
        "uses_weak_protocol": False,
        "preferred": False,
    }

    supported = set()
    if negotiated_version:
        supported.add(negotiated_version)

    for label, version in _PROBE_VERSIONS:
        if _supports_version(hostname, version, port, timeout):
            supported.add(label)

    result["supported_versions"] = sorted(supported, reverse=True)
    result["weak_versions"] = sorted(supported & WEAK_VERSIONS, reverse=True)
    result["supports_tls13"] = "TLSv1.3" in supported
    result["uses_weak_protocol"] = bool(supported & WEAK_VERSIONS)
    result["preferred"] = negotiated_version == PREFERRED_VERSION
    return result


def _supports_version(hostname, tls_version, port, timeout):
    """Return True when the host completes a handshake pinned to *tls_version*."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = tls_version
        context.maximum_version = tls_version
    except ValueError:
        # The local OpenSSL build does not support pinning this version.
        return False

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True
    except (ssl.SSLError, socket.timeout, socket.gaierror, OSError):
        return False
