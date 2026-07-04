"""Input validation helpers.

All user-supplied URLs pass through :func:`validate_and_normalize_url` before
any network activity, providing a single, well-tested choke point that guards
against malformed input and obvious SSRF footguns (localhost / private IPs).
"""

import ipaddress
import re
import socket
from urllib.parse import urlparse

# Hostnames that must never be scanned to reduce SSRF risk.
_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}

# Basic hostname syntax check (RFC 1123 labels).
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class ValidationError(ValueError):
    """Raised when user input fails validation."""


def _is_private_address(hostname):
    """Return True when *hostname* resolves to a private/loopback IP.

    Any resolution failure is treated as *not* private here; the subsequent
    scan will surface the connection error to the user instead.
    """
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        ):
            return True
    return False


def validate_and_normalize_url(raw_url, allow_private=False):
    """Validate *raw_url* and return a normalized ``(url, hostname)`` tuple.

    A missing scheme defaults to ``https://``. The function rejects unsupported
    schemes, malformed hostnames and (unless *allow_private*) targets that
    resolve to private or loopback addresses.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("A URL is required.")

    url = raw_url.strip()
    if len(url) > 500:
        raise ValidationError("URL is too long (max 500 characters).")

    # Default to HTTPS when the user omits a scheme (e.g. "example.com").
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValidationError("Only http and https URLs are supported.")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("Could not determine a hostname from the URL.")

    hostname = hostname.lower()

    # Allow raw IP literals through the syntax check, otherwise enforce it.
    is_ip_literal = _is_ip_literal(hostname)
    if not is_ip_literal and not _HOSTNAME_RE.match(hostname):
        raise ValidationError("The hostname is not valid.")

    if not allow_private:
        if hostname in _BLOCKED_HOSTNAMES:
            raise ValidationError("Scanning localhost is not allowed.")
        if is_ip_literal and _ip_is_private_literal(hostname):
            raise ValidationError("Scanning private IP addresses is not allowed.")
        if not is_ip_literal and _is_private_address(hostname):
            raise ValidationError(
                "This host resolves to a private address and cannot be scanned."
            )

    return url, hostname


def _is_ip_literal(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _ip_is_private_literal(hostname):
    ip = ipaddress.ip_address(hostname)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    )


def is_valid_email(email):
    """Lightweight email sanity check used before WTForms validation."""
    if not email or len(email) > 255:
        return False
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email))


def is_strong_password(password):
    """Return ``(ok, message)`` describing password strength.

    Enforces a minimum length and a mix of character classes so accounts are
    not trivially brute-forced.
    """
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    return True, ""
