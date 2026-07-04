# Project Report — Quantum Safe Readiness Checker (QSRC)

## Abstract

The advent of large-scale quantum computers threatens the public-key
cryptography (RSA, ECC/ECDSA, Diffie-Hellman) that secures virtually all HTTPS
traffic today. Shor's algorithm can, in principle, factor large integers and
compute discrete logarithms in polynomial time, breaking these schemes. The
**Quantum Safe Readiness Checker (QSRC)** is a full-stack web application that
assesses a website's current transport security *and* its exposure to future
quantum attacks, producing an actionable risk score, a quantum-readiness
classification and prioritised remediation guidance.

## 1. Objectives

1. Inspect a target's HTTPS configuration, TLS/SSL certificate, protocol
   versions, cipher suites and security headers.
2. Detect weak protocols, expired and self-signed certificates and missing
   headers.
3. Classify the target's post-quantum readiness from its cryptographic usage.
4. Compute a transparent, weighted cyber-risk score (0–100).
5. Generate recommendations and downloadable PDF/CSV reports.
6. Persist scan history and present an interactive analytics dashboard with
   authentication, roles and an admin panel.

## 2. Scope

QSRC analyses information that is observable from a standard TLS client:
negotiated protocol version, cipher suite, and the server certificate's
metadata and public-key algorithm. It does **not** perform intrusive testing,
exploit vulnerabilities, or require credentials on the target. It is intended
for assessing systems the operator is authorised to test.

## 3. Technology Choices

| Concern | Choice | Rationale |
|---------|--------|-----------|
| Web framework | Flask | Lightweight, explicit, ideal for a modular app |
| ORM / DB | SQLAlchemy + SQLite | Zero-config, parameterised queries, portable |
| Auth | Flask-Login + Werkzeug hashing | Battle-tested session auth, PBKDF2 hashing |
| Forms/CSRF | Flask-WTF | Server-side validation + CSRF out of the box |
| TLS inspection | `ssl`, `socket`, `cryptography` | Standard-library handshake + robust X.509 parsing |
| HTTP checks | `requests` | Ergonomic header/redirect handling |
| Reports | ReportLab, `csv` | High-quality PDFs; native CSV |
| Frontend | Bootstrap 5, Chart.js | Responsive dark UI, free charts |

All components are free and open-source.

## 4. System Design

The application follows a clean, layered architecture:

- **Presentation** — Jinja2 templates + Bootstrap 5, Chart.js dashboards.
- **Application/Routes** — Flask blueprints (`auth`, `dashboard`, `scanner`,
  `report`, `admin`) that validate input, orchestrate scans and render/serve
  results.
- **Domain/Scanner** — a dependency-free Python package that performs the
  actual analysis and returns plain dictionaries. This isolation makes the core
  logic unit-testable and reusable.
- **Persistence** — SQLAlchemy models (`User`, `Scan`, `Recommendation`,
  `Report`, `ActivityLog`) over SQLite.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the architecture diagram, ER
diagram, DFD, flowchart and schema.

## 5. Risk Scoring Methodology

A weighted, additive model keeps scoring transparent and auditable. Each rule
contributes a fixed weight when triggered; the total is capped at 100.

| Rule | Weight |
|------|--------|
| No HTTPS | 40 |
| Expired certificate | 20 |
| Weak/deprecated TLS enabled | 20 |
| Self-signed certificate | 15 |
| Weak cipher suite | 15 |
| Weak public key | 15 |
| Untrusted chain | 10 |
| Missing security headers | 10 |
| Missing HSTS | 10 |
| Certificate expiring ≤ 15 days | 5 |

**Bands:** 0–25 Low · 26–50 Medium · 51–75 High · 76–100 Critical.

## 6. Quantum Readiness Methodology

The certificate's public-key algorithm is the primary signal:

- **RSA** → quantum-vulnerable (Shor's algorithm).
- **ECC / ECDSA / EdDSA** → quantum-vulnerable (elliptic-curve discrete log).
- **DSA** → quantum-vulnerable and already deprecated.

Because no mainstream TLS deployment yet ships production post-quantum
certificates, virtually all real sites are classified **Not Quantum Ready**
today — which is the point: the tool highlights the migration work ahead.
Migration priority is raised when deprecated TLS versions compound the exposure
or when TLS 1.3 (which eases hybrid PQC rollout) is absent.

## 7. Security Considerations

- Passwords stored only as PBKDF2-SHA256 hashes (never plaintext).
- CSRF protection on all state-changing form submissions.
- Input validation and SSRF mitigation (localhost/private-IP scans blocked).
- Parameterised queries via the ORM (no string-built SQL).
- Configurable session timeout and secure-cookie options.
- Structured error handling with JSON/HTML negotiation and an audit log.

## 8. Testing & Validation

The scanner was validated against live public endpoints (e.g. `example.com`),
confirming correct extraction of TLS 1.3, cipher suite, EC/RSA key type, issuer
and expiry, and correct risk/quantum classification. All routes were smoke-
tested (register → login → scan → history → detail → PDF/CSV → admin) returning
expected status codes. Static analysis (pyflakes) and byte-compilation pass
cleanly.

## 9. Limitations & Future Work

- Cipher-suite enumeration is limited to what the local OpenSSL build will
  negotiate; a dedicated TLS-scanning library could enumerate the full server
  preference list.
- Quantum classification is based on the leaf certificate; full-chain and
  key-exchange PQC detection could be added as hybrid schemes deploy.
- Optional integrations: scheduled re-scans, email/Slack alerting, multi-tenant
  organisations, and a Postgres backend for scale.

## 10. Conclusion

QSRC delivers a complete, production-style assessment workflow — from an
authenticated dashboard through live TLS inspection to scored, explainable
reports — helping operators understand both their current security posture and
the road to post-quantum readiness.
