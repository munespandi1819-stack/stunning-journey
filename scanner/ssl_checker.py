"""Low-level SSL/TLS connection helper.

Establishes a single TLS handshake with the target and returns the raw
artefacts (negotiated protocol, cipher tuple and the peer certificate in DER
form) that the more specialised checkers interpret. Centralising the socket
work here avoids opening multiple redundant connections.
"""

import socket
import ssl


def establish_tls_connection(hostname, port=443, timeout=10):
    """Perform one TLS handshake and collect connection metadata.

    Returns a dict describing the negotiated protocol/cipher and the peer
    certificate (both DER bytes and the parsed dict from the ssl module). On
    failure the ``error`` key is populated and the remaining keys are ``None``.
    """
    result = {
        "connected": False,
        "tls_version": None,
        "cipher_name": None,
        "cipher_bits": None,
        "cipher_tuple": None,
        "der_cert": None,
        "peer_cert_dict": None,
        "error": None,
    }

    # A permissive context: we deliberately do NOT verify the chain here so we
    # can still inspect expired or self-signed certificates and report on them.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                result["connected"] = True
                result["tls_version"] = tls.version()
                cipher = tls.cipher()  # (name, protocol, secret_bits)
                if cipher:
                    result["cipher_tuple"] = cipher
                    result["cipher_name"] = cipher[0]
                    result["cipher_bits"] = cipher[2]
                # DER-encoded certificate for detailed parsing downstream.
                result["der_cert"] = tls.getpeercert(binary_form=True)
    except ssl.SSLError as exc:
        result["error"] = f"TLS handshake failed: {exc}"
    except socket.timeout:
        result["error"] = "Connection timed out."
    except socket.gaierror:
        result["error"] = "Hostname could not be resolved."
    except (ConnectionRefusedError, OSError) as exc:
        result["error"] = f"Connection failed: {exc}"

    return result


def get_certificate_with_verification(hostname, port=443, timeout=10):
    """Attempt a *verified* handshake to detect self-signed/untrusted certs.

    Returns ``(verified, error)`` where ``verified`` is True only when the
    default trust store accepts the chain.
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True, None
    except ssl.SSLCertVerificationError as exc:
        return False, str(exc)
    except (ssl.SSLError, socket.timeout, socket.gaierror, OSError) as exc:
        return False, str(exc)
