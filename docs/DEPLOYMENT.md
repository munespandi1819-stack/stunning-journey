# Deployment Guide

QSRC is a standard WSGI Flask application and can be deployed on any Linux host,
container platform or PaaS. Below is a production reference using **Gunicorn**
behind **Nginx**.

## 1. Production configuration

Set environment variables (never commit secrets):

```bash
export FLASK_CONFIG=production
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export SESSION_COOKIE_SECURE=1          # requires HTTPS
export DATABASE_URL="sqlite:////var/lib/qsrc/database.db"   # or Postgres URI
export SCAN_TIMEOUT=10
```

The `production` config forces `SESSION_COOKIE_SECURE=True` and disables debug.

## 2. Install a WSGI server

```bash
pip install -r requirements.txt
pip install gunicorn
```

The application factory exposes a module-level `app`, so the WSGI entry point is
`app:app`.

## 3. Run with Gunicorn

```bash
gunicorn --workers 4 --bind 127.0.0.1:8000 app:app
```

> Note: TLS probing performs blocking network I/O. Use several workers (and/or
> threads: `--threads 2`) so one slow target does not block others.

## 4. systemd service (example)

`/etc/systemd/system/qsrc.service`:

```ini
[Unit]
Description=Quantum Safe Readiness Checker
After=network.target

[Service]
User=www-data
WorkingDirectory=/opt/QuantumSafeChecker
Environment="FLASK_CONFIG=production"
Environment="SECRET_KEY=change-me"
Environment="SESSION_COOKIE_SECURE=1"
ExecStart=/opt/QuantumSafeChecker/venv/bin/gunicorn --workers 4 --bind 127.0.0.1:8000 app:app
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now qsrc
```

## 5. Nginx reverse proxy (with TLS)

```nginx
server {
    listen 443 ssl;
    server_name qsrc.example.com;

    ssl_certificate     /etc/letsencrypt/live/qsrc.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/qsrc.example.com/privkey.pem;

    location /static/ {
        alias /opt/QuantumSafeChecker/static/;
        expires 7d;
    }

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 80;
    server_name qsrc.example.com;
    return 301 https://$host$request_uri;
}
```

## 6. Docker (optional)

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn
COPY . .
ENV FLASK_CONFIG=production
EXPOSE 8000
CMD ["gunicorn", "--workers", "4", "--bind", "0.0.0.0:8000", "app:app"]
```

```bash
docker build -t qsrc .
docker run -e SECRET_KEY=change-me -p 8000:8000 qsrc
```

## 7. Persistence & backups

- The SQLite database lives at `instance/database.db` (or `DATABASE_URL`).
  Persist this path with a Docker volume / bind mount.
- Generated reports are written to `reports/generated/`; mount if you need to
  retain them, or treat them as ephemeral (they are regenerated on demand).

## 8. Hardening checklist

- [ ] Strong, unique `SECRET_KEY`
- [ ] `SESSION_COOKIE_SECURE=1` and HTTPS enforced
- [ ] Run behind a reverse proxy; do **not** expose the dev server
- [ ] Restrict outbound egress if running in a sensitive network
- [ ] Regular database backups
- [ ] Keep dependencies patched (`pip list --outdated`)
