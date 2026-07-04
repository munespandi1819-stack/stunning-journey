# Architecture & Design

This document contains the architecture diagram, ER diagram, database schema,
data-flow diagram (DFD) and the scan flowchart. Diagrams use
[Mermaid](https://mermaid.js.org/) which renders natively on GitHub.

---

## 1. Architecture Diagram

```mermaid
flowchart TB
    subgraph Client["Browser (Client)"]
        UI["Bootstrap 5 UI + Chart.js\nDark Dashboard"]
    end

    subgraph Flask["Flask Application"]
        direction TB
        BP["Blueprints\nauth / dashboard / scanner / report / admin"]
        EXT["Extensions\nFlask-Login · Flask-WTF (CSRF) · SQLAlchemy"]
        subgraph Engine["Scanner Package"]
            HTTPS["https_checker"]
            SSL["ssl_checker"]
            TLS["tls_checker"]
            CIPH["cipher_checker"]
            CERT["certificate_checker"]
            QNT["quantum_checker"]
            RISK["risk_engine"]
            REC["recommendation_engine"]
            ORCH["orchestrator"]
        end
        RPT["report_generator\n(ReportLab PDF / CSV)"]
    end

    DB[("SQLite\nvia SQLAlchemy ORM")]
    TARGET["Target Website / Server\n(HTTPS/TLS)"]

    UI -->|HTTP/JSON| BP
    BP --> EXT
    BP --> ORCH
    ORCH --> HTTPS & SSL & TLS & CIPH & CERT
    CERT --> QNT
    TLS --> QNT
    ORCH --> RISK --> REC
    HTTPS -->|requests| TARGET
    SSL -->|socket/ssl| TARGET
    TLS -->|socket/ssl| TARGET
    BP --> RPT
    EXT <--> DB
    BP <--> DB
```

The **scanner package has no Flask/DB dependency** — it is pure Python and
returns a plain dict, which keeps it testable and reusable. The **routes layer**
is the only place that persists results and renders templates.

---

## 2. Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ SCANS : "runs"
    USERS ||--o{ ACTIVITY_LOGS : "generates"
    USERS ||--o{ REPORTS : "requests"
    SCANS ||--o{ RECOMMENDATIONS : "has"
    SCANS ||--o{ REPORTS : "produces"

    USERS {
        int id PK
        string username UK
        string email UK
        string password_hash
        string role
        datetime created_at
        datetime last_login
    }
    SCANS {
        int id PK
        int user_id FK
        string url
        string hostname
        datetime scan_date
        bool https_enabled
        string tls_version
        string cipher_suite
        bool hsts_enabled
        string cert_issuer
        string cert_subject
        datetime cert_expiry
        bool cert_expired
        bool cert_self_signed
        string cert_key_type
        int cert_key_bits
        int risk_score
        string risk_level
        string quantum_status
        string migration_priority
        text security_headers
        text raw_findings
        text error
    }
    RECOMMENDATIONS {
        int id PK
        int scan_id FK
        string category
        string severity
        string message
    }
    REPORTS {
        int id PK
        int scan_id FK
        int user_id FK
        string report_type
        string filename
        datetime created_at
    }
    ACTIVITY_LOGS {
        int id PK
        int user_id FK
        string action
        string detail
        string ip_address
        datetime timestamp
    }
```

---

## 3. Database Schema

| Table | Column | Type | Notes |
|-------|--------|------|-------|
| **users** | id | INTEGER | PK |
| | username | VARCHAR(80) | unique, indexed |
| | email | VARCHAR(255) | unique, indexed |
| | password_hash | VARCHAR(255) | PBKDF2-SHA256 |
| | role | VARCHAR(20) | `user` / `admin` |
| | created_at | DATETIME | default now |
| | last_login | DATETIME | nullable |
| **scans** | id | INTEGER | PK |
| | user_id | INTEGER | FK → users.id, indexed |
| | url / hostname | VARCHAR | target |
| | scan_date | DATETIME | indexed |
| | https_enabled / hsts_enabled | BOOLEAN | |
| | tls_version / cipher_suite | VARCHAR | |
| | cert_issuer / cert_subject | VARCHAR(255) | |
| | cert_expiry / cert_valid_from | DATETIME | |
| | cert_expired / cert_self_signed | BOOLEAN | |
| | cert_key_type / cert_key_bits | VARCHAR / INT | e.g. RSA/2048 |
| | risk_score / risk_level | INT / VARCHAR | 0–100, category |
| | quantum_status / migration_priority | VARCHAR | |
| | security_headers / raw_findings | TEXT | JSON blobs |
| | error | TEXT | nullable |
| **recommendations** | id | INTEGER | PK |
| | scan_id | INTEGER | FK → scans.id |
| | category / severity / message | VARCHAR | |
| **reports** | id | INTEGER | PK |
| | scan_id / user_id | INTEGER | FKs |
| | report_type / filename | VARCHAR | pdf/csv |
| | created_at | DATETIME | |
| **activity_logs** | id | INTEGER | PK |
| | user_id | INTEGER | FK (nullable) |
| | action / detail / ip_address | VARCHAR | |
| | timestamp | DATETIME | indexed |

Deleting a user cascades to their scans, activity logs; deleting a scan
cascades to its recommendations and reports (`cascade="all, delete-orphan"`).

---

## 4. Data-Flow Diagram (DFD)

```mermaid
flowchart LR
    U(("User")) -->|URL| P1["1.0 Validate & Normalize URL"]
    P1 -->|clean URL| P2["2.0 Run Scan Orchestrator"]
    P2 -->|network probes| EXT["External Website"]
    EXT -->|cert / headers / TLS| P2
    P2 -->|findings| P3["3.0 Score Risk & Quantum Readiness"]
    P3 -->|scored result| P4["4.0 Generate Recommendations"]
    P4 -->|scan record| D1[("D1 Scans DB")]
    D1 -->|history| U
    D1 -->|scan data| P5["5.0 Generate Report (PDF/CSV)"]
    P5 -->|download| U
    U -->|credentials| P6["6.0 Authentication"]
    P6 --> D2[("D2 Users DB")]
    P2 --> D3[("D3 Activity Log")]
```

---

## 5. Scan Flowchart

```mermaid
flowchart TD
    A([Start: user submits URL]) --> B{Valid & allowed URL?}
    B -- No --> B1[Show validation error] --> Z([End])
    B -- Yes --> C[HTTPS + security-header check]
    C --> D[TLS handshake - capture cert, cipher, version]
    D --> E[Verified handshake - trust check]
    E --> F[Parse X.509 certificate]
    F --> G[Analyse TLS versions]
    G --> H[Analyse cipher suite]
    H --> I[Quantum readiness rules]
    I --> J[Weighted risk score]
    J --> K[Generate recommendations]
    K --> L[(Persist scan + recommendations)]
    L --> M[Log activity]
    M --> N[Redirect to result page]
    N --> Z([End])
```

---

## 6. Request Lifecycle (Sequence)

```mermaid
sequenceDiagram
    participant B as Browser
    participant R as scanner route
    participant O as orchestrator
    participant T as Target
    participant DB as SQLite

    B->>R: POST /scan (url, csrf)
    R->>R: validate_and_normalize_url()
    R->>O: run_full_scan(url, host)
    O->>T: HTTPS GET + TLS handshakes
    T-->>O: headers, certificate, cipher, version
    O-->>R: findings + score + recommendations
    R->>DB: INSERT scan + recommendations
    R->>DB: INSERT activity log
    R-->>B: 302 redirect to /scan/<id>
```
