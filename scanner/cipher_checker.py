"""Cipher-suite analysis.

Interprets the cipher suite negotiated during the primary handshake and flags
known-weak primitives (RC4, 3DES, CBC, export/NULL ciphers, small keys).
"""

# Substrings that indicate a weak or deprecated cipher primitive.
WEAK_CIPHER_MARKERS = {
    "RC4": "RC4 stream cipher is broken.",
    "3DES": "3DES (Triple DES) is deprecated and slow.",
    "DES": "Single DES offers only 56-bit security.",
    "NULL": "NULL cipher provides no encryption.",
    "EXPORT": "Export-grade ciphers are intentionally weak.",
    "MD5": "MD5-based MAC is cryptographically broken.",
    "RC2": "RC2 is a weak, deprecated cipher.",
    "CBC": "CBC-mode ciphers are vulnerable to padding oracle attacks.",
    "ANON": "Anonymous cipher suites provide no authentication.",
}


def analyze_cipher(cipher_name, cipher_bits):
    """Return a findings dict grading the negotiated cipher suite."""
    result = {
        "cipher_name": cipher_name,
        "cipher_bits": cipher_bits,
        "is_weak": False,
        "weak_reasons": [],
        "forward_secrecy": False,
    }

    if not cipher_name:
        result["weak_reasons"].append("No cipher information was available.")
        return result

    upper = cipher_name.upper()

    for marker, reason in WEAK_CIPHER_MARKERS.items():
        if marker in upper:
            result["is_weak"] = True
            result["weak_reasons"].append(reason)

    # Fewer than 128 bits of symmetric security is considered weak.
    if isinstance(cipher_bits, int) and cipher_bits < 128:
        result["is_weak"] = True
        result["weak_reasons"].append(
            f"Symmetric key size is only {cipher_bits} bits (want >= 128)."
        )

    # Ephemeral key exchange (ECDHE/DHE) provides forward secrecy.
    if "ECDHE" in upper or "DHE" in upper or upper.startswith("TLS_"):
        result["forward_secrecy"] = True

    return result
