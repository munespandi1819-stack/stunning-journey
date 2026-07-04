"""Post-quantum readiness analysis.

Applies a simple, transparent rule set to the certificate and TLS findings to
estimate how exposed a site is to future quantum attacks. Classical
public-key algorithms (RSA, ECC/ECDSA, DSA, DH) are all breakable by a
sufficiently large quantum computer via Shor's algorithm, so their presence
means the site is not yet quantum ready.
"""

# Public-key algorithms that are vulnerable to Shor's algorithm.
QUANTUM_VULNERABLE_KEYS = {"RSA", "EC", "DSA", "ECDSA", "DH", "DHE", "ECDHE"}

# Key types that are (currently) considered post-quantum or out of scope for
# Shor's algorithm. Note: EdDSA is still classically ECC-based and therefore
# quantum-vulnerable; it is listed here only for completeness of the mapping.
QUANTUM_SAFE_KEYS = set()  # No mainstream TLS PQC deployment is detected yet.


def analyze_quantum_readiness(cert_findings, tls_findings, cipher_findings):
    """Return a quantum-readiness findings dict.

    The result includes a categorical status, a migration priority and a list
    of human-readable notes explaining the reasoning.
    """
    result = {
        "status": "Unknown",
        "migration_priority": "Low",
        "vulnerable_components": [],
        "notes": [],
        "quantum_ready": False,
    }

    notes = []
    vulnerable = []

    key_type = (cert_findings.get("key_type") or "").upper()

    # --- Public-key algorithm assessment ------------------------------
    if key_type in {"RSA"}:
        vulnerable.append("RSA public key")
        notes.append(
            "RSA is breakable by Shor's algorithm on a large quantum computer; "
            "plan migration to post-quantum cryptography."
        )
    elif key_type in {"EC", "ECDSA", "ED25519", "ED448"}:
        vulnerable.append("Elliptic-curve public key")
        notes.append(
            "Elliptic-curve keys (ECC/EdDSA) are quantum-vulnerable; plan "
            "migration to post-quantum signatures."
        )
    elif key_type in {"DSA"}:
        vulnerable.append("DSA public key")
        notes.append("DSA is quantum-vulnerable and already deprecated.")
    elif key_type:
        notes.append(f"Public-key type '{key_type}' could not be classified.")

    # --- Key-exchange assessment (from cipher suite) ------------------
    cipher_name = (cipher_findings.get("cipher_name") or "").upper()
    if "ECDHE" in cipher_name or "ECDH" in cipher_name:
        vulnerable.append("ECDHE key exchange")
    elif "DHE" in cipher_name or "DH" in cipher_name:
        vulnerable.append("DH key exchange")

    # --- TLS version influences priority, not vulnerability directly --
    supports_tls13 = tls_findings.get("supports_tls13")
    uses_weak_protocol = tls_findings.get("uses_weak_protocol")
    if supports_tls13:
        notes.append(
            "TLS 1.3 is supported, which eases a future hybrid post-quantum "
            "key-exchange rollout."
        )
    if uses_weak_protocol:
        notes.append(
            "Deprecated TLS versions are enabled; these must be disabled before "
            "any quantum-safe migration."
        )

    # --- Derive status & migration priority ---------------------------
    if not vulnerable:
        # No classical public-key crypto detected (rare in practice today).
        result["status"] = "Quantum Ready"
        result["quantum_ready"] = True
        result["migration_priority"] = "Low"
        if not notes:
            notes.append("No quantum-vulnerable cryptography was detected.")
    else:
        result["status"] = "Not Quantum Ready"
        result["quantum_ready"] = False
        # Priority rises when weak protocols compound the exposure.
        if uses_weak_protocol or not supports_tls13:
            result["migration_priority"] = "High"
        else:
            result["migration_priority"] = "Medium"

    result["vulnerable_components"] = vulnerable
    result["notes"] = notes
    return result
