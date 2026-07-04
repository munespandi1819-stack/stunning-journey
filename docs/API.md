# API Documentation

QSRC exposes a mix of HTML routes (for the browser UI) and JSON endpoints (for
programmatic use). All authenticated endpoints rely on the **session cookie**
issued at login. HTML form POSTs are protected by CSRF tokens; the JSON
`POST /api/scan` endpoint is CSRF-exempt for scripted clients but still
requires an authenticated session.

Base URL (development): `http://localhost:5000`

---

## Authentication

### `POST /register`
Create a new account. The first account created becomes an administrator.

Form fields: `username`, `email`, `password`, `confirm_password`, `csrf_token`.

Responses: `302` redirect to `/login` on success; `200` (form re-render) with
flash messages on validation error.

### `POST /login`
Authenticate and start a session.

Form fields: `username`, `password`, `remember` (optional), `csrf_token`.

Responses: `302` to dashboard on success; `200` with error flash otherwise.

### `GET /logout`
Ends the current session. `302` redirect to `/login`.

---

## Scanning

### `POST /api/scan`  *(JSON)*
Run a full scan and persist the result.

Request body:
```json
{ "url": "https://example.com" }
```

Success `201`:
```json
{
  "id": 1,
  "url": "https://example.com",
  "hostname": "example.com",
  "https_enabled": true,
  "tls_version": "TLSv1.3",
  "cipher_suite": "TLS_AES_256_GCM_SHA384",
  "cert_issuer": "…",
  "cert_expiry": "2026-08-29T21:41:26",
  "cert_expired": false,
  "cert_self_signed": false,
  "cert_key_type": "EC",
  "cert_key_bits": 256,
  "risk_score": 20,
  "risk_level": "Low",
  "quantum_status": "Not Quantum Ready",
  "migration_priority": "Medium",
  "security_headers": { "…": "…" },
  "recommendations": [
    { "id": 1, "category": "Quantum", "severity": "medium", "message": "…" }
  ],
  "error": null
}
```

Errors: `400` `{ "error": "…" }` for invalid/blocked URLs; `401` if not
authenticated.

### `GET/POST /scan`
HTML scan form. On valid POST (`url`, `csrf_token`), runs the scan and redirects
to the detail page.

---

## History

### `GET /history`
HTML history view. Query params:
- `q` — search substring on URL
- `sort` — `date` | `risk` | `url` | `quantum`
- `order` — `asc` | `desc`
- `page` — page number (10 per page)

### `GET /api/history`  *(JSON)*
Returns an array of the current user's scans (each shaped like the `/api/scan`
response).

### `GET /scan/<id>`
HTML detail page for a single scan (owner or admin only).

### `POST /scan/<id>/delete`
Deletes a scan (owner or admin). Form field: `csrf_token`. `302` to `/history`.

---

## Reports

### `GET /report/<id>/pdf`
Generates and streams a PDF report (`application/pdf`).

### `GET /report/<id>/csv`
Generates and streams a CSV report (`text/csv`).

---

## Dashboard

### `GET /dashboard`
Main dashboard HTML.

### `GET /api/dashboard/stats`  *(JSON)*
```json
{
  "total": 12,
  "high_risk": 3,
  "medium_risk": 4,
  "low_risk": 5,
  "risk_counts": { "Low": 5, "Medium": 4, "High": 2, "Critical": 1 },
  "quantum_ready": 1,
  "quantum_vulnerable": 11,
  "recent": [ { "id": 12, "url": "…", "risk_score": 40, "risk_level": "Medium", "quantum_status": "…", "scan_date": "…" } ]
}
```

---

## Admin (admin role required)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET  | `/admin` | Platform statistics, users, recent scans, activity log |
| POST | `/admin/user/<id>/delete` | Delete a user (cannot delete last admin/self) |
| POST | `/admin/user/<id>/toggle-role` | Promote/demote between user and admin |

---

## Status Codes

| Code | Meaning |
|------|---------|
| 200 | OK (HTML/JSON) |
| 201 | Scan created |
| 302 | Redirect (auth flows) |
| 400 | Bad request / invalid URL |
| 401 | Authentication required |
| 403 | Forbidden (not owner / not admin) |
| 404 | Not found |
| 500 | Server error (transaction rolled back) |
