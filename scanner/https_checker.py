"""HTTPS availability and security-header inspection.

Uses :mod:`requests` to determine whether a target serves content over HTTPS
and to collect the HTTP security headers that influence the risk score.
"""

import requests

# Security headers we grade a site against. The keys are the canonical header
# names; the values are short human-readable descriptions used in reports.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS (forces HTTPS)",
    "Content-Security-Policy": "Content Security Policy",
    "X-Frame-Options": "Clickjacking protection",
    "X-Content-Type-Options": "MIME-sniffing protection",
    "Referrer-Policy": "Referrer policy",
    "Permissions-Policy": "Feature/permissions policy",
}


def check_https(url, hostname, timeout=10):
    """Probe *url* over HTTPS and return a findings dictionary.

    The returned dict always contains the same keys so downstream engines can
    rely on its shape even when the request fails.
    """
    result = {
        "https_enabled": False,
        "https_reachable": False,
        "status_code": None,
        "final_url": None,
        "redirected_to_https": False,
        "hsts_enabled": False,
        "security_headers": {},
        "missing_headers": [],
        "error": None,
    }

    https_url = _force_https(url)

    try:
        response = requests.get(
            https_url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "QSRC-Scanner/1.0"},
        )
        result["https_reachable"] = True
        result["https_enabled"] = response.url.lower().startswith("https://")
        result["status_code"] = response.status_code
        result["final_url"] = response.url
        result["redirected_to_https"] = response.url.lower().startswith("https://")

        headers = response.headers
        present = {}
        missing = []
        for header, description in SECURITY_HEADERS.items():
            if header in headers:
                present[header] = headers.get(header)
            else:
                missing.append({"header": header, "description": description})
        result["security_headers"] = present
        result["missing_headers"] = missing
        result["hsts_enabled"] = "Strict-Transport-Security" in headers
    except requests.exceptions.SSLError as exc:
        # An SSL error still tells us HTTPS is *offered* but broken.
        result["https_reachable"] = True
        result["https_enabled"] = True
        result["error"] = f"SSL error: {exc}"
    except requests.exceptions.RequestException as exc:
        result["error"] = f"HTTPS request failed: {exc}"

    # If HTTPS was unreachable, check whether plain HTTP responds at all so we
    # can distinguish "no HTTPS" from "host down".
    if not result["https_reachable"]:
        result["http_only"] = _check_http_only(url, timeout)
    else:
        result["http_only"] = False

    return result


def _force_https(url):
    if url.lower().startswith("http://"):
        return "https://" + url[len("http://") :]
    if not url.lower().startswith("https://"):
        return "https://" + url
    return url


def _check_http_only(url, timeout):
    """Return True when the host responds over plain HTTP but not HTTPS."""
    http_url = url
    if http_url.lower().startswith("https://"):
        http_url = "http://" + http_url[len("https://") :]
    elif not http_url.lower().startswith("http://"):
        http_url = "http://" + http_url
    try:
        requests.get(
            http_url,
            timeout=timeout,
            allow_redirects=False,
            headers={"User-Agent": "QSRC-Scanner/1.0"},
        )
        return True
    except requests.exceptions.RequestException:
        return False
