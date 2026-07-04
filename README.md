# Quantum Safe Readiness Checker (QSRC)

A full-stack web application that analyses websites and servers to determine
whether they are prepared for the transition to **post-quantum cryptography**.
QSRC inspects HTTPS configuration, SSL/TLS certificates, TLS versions, cipher
suites and certificate metadata, then computes a weighted cyber-risk score,
estimates quantum readiness, generates prioritised recommendations, stores scan
history and presents everything in an interactive dark-themed dashboard.

Built entirely with **free and open-source** technologies.

---

## Features

- **Authentication** — registration, login/logout, session management, hashed
  passwords, user/admin roles and an admin panel. The first account created
  automatically becomes the administrator.
- **Website scanner** — HTTPS check, certificate issuer/expiry/subject, TLS
  version detection, cipher-suite strength, HSTS and security-header audit,
  detection of weak protocols, expired and self-signed certificates.
- **Quantum readiness module** — flags quantum-vulnerable public-key
  cryptography (RSA, ECC/ECDSA, DSA) and assigns a migration priority.
- **Risk engine** — transparent weighted scoring (0–100) mapped to
  Low / Medium / High / Critical.
- **Recommendation engine** — actionable, severity-ranked remediation advice.
- **Reports** — downloadable **PDF** and **CSV** with an executive summary,
  scan results, risk score, quantum readiness and recommendations.
- **History** — searchable, sortable, paginated list of previous scans with
  delete support.
- **Interactive dashboard** — Chart.js graphs, animated counters, progress
  bars and a recent-activity feed.
- **Security** — password hashing, CSRF protection, input validation,
  parameterised SQL (via SQLAlchemy ORM), session timeout, secure-cookie
  options, structured error handling and an audit activity log.

---

## Tech Stack

| Layer     | Technology |
|-----------|------------|
| Backend   | Python 3, Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF |
| Database  | SQLite (via SQLAlchemy ORM) |
| Crypto/Net| `cryptography`, `requests`, Python `ssl`/`socket` |
| Reports   | ReportLab (PDF), `csv` (CSV) |
| Frontend  | HTML5, CSS3, Bootstrap 5, JavaScript, Chart.js |

All front-end libraries are loaded from public CDNs; all Python dependencies
are open-source and pinned in `requirements.txt`.

---

## Project Structure

```
QuantumSafeChecker/
├── app.py                     # Application factory + entry point
├── config.py                  # Environment-aware configuration
├── forms.py                   # Flask-WTF forms (CSRF-protected)
├── requirements.txt
├── instance/
│   └── database.db            # SQLite database (created at runtime)
├── models/
│   ├── database.py            # Shared SQLAlchemy handle
│   ├── user.py                # User model + password hashing
│   └── scan.py                # Scan, Recommendation, Report, ActivityLog
├── routes/
│   ├── auth.py                # register / login / logout
│   ├── dashboard.py           # dashboard + stats API
│   ├── scanner.py             # run scan, history, detail, delete, JSON API
│   ├── report.py              # PDF / CSV downloads
│   └── admin.py               # admin panel
├── scanner/
│   ├── https_checker.py       # HTTPS + security headers
│   ├── ssl_checker.py         # low-level TLS handshake
│   ├── tls_checker.py         # TLS version analysis
│   ├── cipher_checker.py      # cipher-suite grading
│   ├── certificate_checker.py # X.509 parsing (cryptography)
│   ├── quantum_checker.py     # post-quantum readiness rules
│   ├── risk_engine.py         # weighted risk scoring
│   ├── recommendation_engine.py
│   └── orchestrator.py        # ties every checker together
├── utils/
│   ├── helpers.py             # logging, decorators, formatting
│   ├── validators.py          # URL / email / password validation
│   └── report_generator.py    # PDF & CSV generation
├── templates/                 # Jinja2 templates (dark theme)
├── static/
│   ├── css/style.css
│   └── js/{dashboard.js,charts.js}
├── reports/generated/         # generated PDF/CSV artefacts
└── docs/                      # architecture, ER diagram, DFD, deployment…
```

---

## Quick Start

Requires Python 3.10+ (developed and tested on Python 3).

```bash
# 1. Clone and enter the project
cd QuantumSafeChecker

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) configure secrets
export SECRET_KEY="a-long-random-string"
export FLASK_CONFIG=development

# 5. Run the app
python app.py                     # serves on http://localhost:5000
```

Then open <http://localhost:5000>, register the first account (it becomes the
admin), and run your first scan against e.g. `https://example.com`.

See [`docs/INSTALLATION.md`](docs/INSTALLATION.md) for a detailed guide and
[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for production deployment.

---

## Configuration

Configuration is environment-driven (see `config.py`):

| Variable | Default | Purpose |
|----------|---------|---------|
| `SECRET_KEY` | dev key | Signs sessions & CSRF tokens (**set in prod**) |
| `FLASK_CONFIG` | `development` | `development` / `production` / `testing` |
| `DATABASE_URL` | local SQLite | SQLAlchemy database URI |
| `SESSION_TIMEOUT_MINUTES` | `30` | Session lifetime |
| `SESSION_COOKIE_SECURE` | `0` | Set `1` to send cookies over HTTPS only |
| `SCAN_TIMEOUT` | `10` | Per-connection network timeout (seconds) |
| `PORT` | `5000` | Listen port |

---

## API

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/register` | Create an account |
| POST | `/login` | Authenticate |
| GET  | `/logout` | End session |
| GET  | `/dashboard` | Dashboard page |
| GET  | `/api/dashboard/stats` | Dashboard stats (JSON) |
| GET/POST | `/scan` | Scan form / run scan |
| POST | `/api/scan` | Run a scan (JSON: `{"url": "..."}`) |
| GET  | `/history` | Scan history (search/sort/paginate) |
| GET  | `/api/history` | History as JSON |
| GET  | `/scan/<id>` | Scan detail |
| POST | `/scan/<id>/delete` | Delete a scan |
| GET  | `/report/<id>/pdf` | Download PDF report |
| GET  | `/report/<id>/csv` | Download CSV report |
| GET  | `/admin` | Admin panel (admin only) |

Full request/response details are in [`docs/API.md`](docs/API.md).

---

## Security Notes

QSRC deliberately performs an **unverified** TLS handshake so it can still
inspect expired/self-signed certificates, and a **separate verified** handshake
to determine trust. The URL validator blocks scans of `localhost` and private
IP ranges to reduce SSRF risk. This tool is intended for assessing systems you
are authorised to test.

---

## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [API Documentation](docs/API.md)
- [Architecture, ER Diagram, DFD, Flowchart & Schema](docs/ARCHITECTURE.md)
- [Project Report](docs/PROJECT_REPORT.md)
- [Deployment Guide](docs/DEPLOYMENT.md)

---

## License

Released under the MIT License. Uses only free/open-source dependencies.
