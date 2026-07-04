# Installation Guide

This guide covers a local development installation of the Quantum Safe
Readiness Checker (QSRC).

## Prerequisites

- **Python 3.10 or newer** (`python3 --version`)
- **pip** and **venv** (bundled with modern Python)
- **git** (to clone the repository)
- Outbound network access on ports **443/80** (the scanner connects to targets)

## Steps

### 1. Obtain the source

```bash
git clone <your-repo-url> QuantumSafeChecker
cd QuantumSafeChecker
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure environment (optional but recommended)

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export FLASK_CONFIG=development
```

On Windows PowerShell:

```powershell
$env:SECRET_KEY = "your-random-secret"
$env:FLASK_CONFIG = "development"
```

### 5. Initialise the database

The database is created automatically on first run (`db.create_all()` in the
application factory). No manual migration step is required for the default
SQLite backend. The file is written to `instance/database.db`.

### 6. Run the application

```bash
python app.py
```

Visit <http://localhost:5000>.

### 7. Create the first (admin) account

Open `/register` and create an account. **The first account created is
automatically granted the `admin` role.** Subsequent accounts are regular
users.

## Running the test smoke-check

A quick manual verification:

```bash
# In one terminal
python app.py

# In another
curl -i http://localhost:5000/login      # expect HTTP 200
```

## Troubleshooting

| Symptom | Cause / Fix |
|---------|-------------|
| `ModuleNotFoundError` | Virtual environment not activated or deps not installed |
| Scan always errors with "timed out" | Outbound 443 blocked by a firewall/proxy |
| "Scanning private IP addresses is not allowed" | Target resolves to a private/loopback IP (by design) |
| CSRF errors on forms | Ensure cookies are enabled and `SECRET_KEY` is stable across restarts |
| Reports fail to download | Ensure `reports/generated/` is writable |
