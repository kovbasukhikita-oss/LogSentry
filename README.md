<div align="center">

# 🛡️ LogSentry

**Autonomous Air-Gapped Log Analytics & ML Anomaly Detection System**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![CI Tests](https://github.com/kovbasukhikita-oss/LogSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/kovbasukhikita-oss/LogSentry/actions/workflows/ci.yml)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Scikit-learn](https://img.shields.io/badge/Scikit--learn-1.4+-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![DuckDB](https://img.shields.io/badge/DuckDB-0.10+-FFF000?logo=duckdb&logoColor=black)](https://duckdb.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

*A fully self-contained, privacy-first SRE monitoring platform that parses heterogeneous log streams, detects infrastructure anomalies via hybrid statistical + ML methods, and generates actionable incident remediation plans — all without sending a single byte to the cloud.*

</div>

---

## 📋 Table of Contents

- [Problem Statement](#-problem-statement)
- [System Architecture](#-system-architecture)
- [Key Engineering Features](#-key-engineering-features)
- [MITRE ATT&CK Threat Mapping](#-mitre-attck-threat-mapping)
- [ML Benchmark (Baseline vs Hybrid)](#-ml-benchmark-baseline-vs-hybrid)
- [Comparison: LogSentry vs ELK Stack vs Splunk](#-comparison-logsentry-vs-elk-stack-vs-splunk)
- [Interface Preview](#-interface-preview)
- [Quickstart](#-quickstart)
- [Project Structure](#-project-structure)
- [Detection Model Details](#-detection-model-details)
- [Supported Log Formats](#-supported-log-formats)
- [Tech Stack](#-tech-stack)

---

## 🎯 Problem Statement

Modern microservice architectures generate massive volumes of heterogeneous logs across dozens of services. Three critical threats often go undetected by conventional threshold-based monitoring:

| Threat | Why Traditional Tools Miss It |
|--------|-------------------------------|
| **Credential Stuffing / Brute-Force (401/403)** | Low-latency attack bursts blend into normal traffic volume metrics |
| **Database Pool Exhaustion (500/502/504)** | Cascading failures start with gradual latency creep invisible to static thresholds |
| **Silent Performance Degradation** | A service with baseline 15ms degrading to 150ms won't trigger a fixed 500ms alert |

**LogSentry** solves this by combining per-service statistical profiling with multivariate machine learning, operating entirely within the organization's security perimeter.

---

## 🏗 System Architecture

```mermaid
flowchart LR
    A["📁 Raw Logs\n(.log / .json / .csv\n/ Syslog / Nginx)"] --> B["🔍 Format Sniffer\n& Regex Cascade\n(core/parser.py)"]
    B --> C["📐 Unified Schema\n6 Canonical Columns\n(Schema Lock)"]
    C --> D["📊 Level 1:\nRobust Z-Score\n(Median / MAD)"]
    D --> E["🤖 Level 2:\nIsolation Forest\n(11 Features)"]
    E --> F["🏷️ Anomaly\nClassifier\n(6 Threat Classes)"]
    F --> G["🗄️ DuckDB\nIn-Memory SQL"]
    F --> H["🚨 SRE Runbooks\n& Auto-RCA"]
    G --> I["📊 Streamlit\nCyber Dashboard"]
    H --> I

    style A fill:#1a1a2e,stroke:#00e676,color:#e0ffe8
    style B fill:#0f2318,stroke:#00e676,color:#e0ffe8
    style C fill:#0f2318,stroke:#00e676,color:#e0ffe8
    style D fill:#0f2318,stroke:#00e676,color:#e0ffe8
    style E fill:#0f2318,stroke:#00e676,color:#e0ffe8
    style F fill:#0f2318,stroke:#ff5252,color:#ffe0e0
    style G fill:#0f2318,stroke:#40c4ff,color:#e0f0ff
    style H fill:#0f2318,stroke:#ff5252,color:#ffe0e0
    style I fill:#0f2318,stroke:#00e676,color:#e0ffe8
```

---

## ⚙️ Key Engineering Features

### 1. Multi-Format Log Normalization (`core/parser.py`)
- **Format Sniffer** with cascading detection: JSON/NDJSON → CSV/TSV → Regex text parsing
- **5 compiled regex engines**: Nginx/Apache Combined, Structured App Logs, Syslog RFC-3164, Syslog RFC-5424, Heuristic Fallback
- **33-alias column mapping** normalizes arbitrary field names (`ts`, `svc`, `severity`, `rt`, `duration` → canonical schema)
- Automatic unit conversion (seconds → milliseconds) and mutual field inference (`level` ↔ `status_code`)

### 2. Two-Stage Anomaly Detection (`core/detector.py`)
- **Level 1 — Grouped Robust Z-Score**: Per-service statistical deviation using Median Absolute Deviation (MAD), with classical mean/std fallback for zero-MAD edge cases. One-sided detection captures only latency spikes (upward deviations).
- **Level 2 — Multivariate Isolation Forest**: 200-tree ensemble (`max_samples=min(64, n)`) trained on 11 engineered features (including explicit `401`/`403` flags and sliding-window auth-burst density):

  | # | Feature | Purpose |
  |---|---------|---------|
  | 1 | `response_time_ms` | Raw latency signal |
  | 2 | `z_score` | Statistical deviation from service baseline |
  | 3 | `is_5xx` | Binary server error flag |
  | 4 | `is_auth_err` | Combined authentication failure flag (`401` / `403`) |
  | 5 | `is_401` | Explicit HTTP `401 Unauthorized` flag |
  | 6 | `is_403` | Explicit HTTP `403 Forbidden` flag |
  | 7 | `rolling_auth_count` | Sliding window (`w=10`) count of `401`/`403` failures |
  | 8 | `rolling_auth_rate` | Sliding window (`w=10`) density of `401`/`403` failures |
  | 9 | `level_weight` | Ordinal severity (`DEBUG=0` → `CRITICAL=4`) |
  | 10 | `rolling_error_rate` | Sliding window (`w=10`) overall `4xx`/`5xx` density |
  | 11 | `log1p(msg_length)` | Log-transformed message length for stacktrace detection |

- **Composite classifier** produces 6 distinct anomaly categories with normalized `anomaly_score` (0–100)

### 3. Sub-5ms In-Memory SQL Analytics (`core/database.py`)
- DuckDB columnar engine with zero-copy DataFrame registration
- 4 preset SRE queries: SLA percentiles (p50–p99), top anomalies, per-minute error timeline, heavy requests by Z-Score
- Full ANSI SQL interface for ad-hoc investigation

### 4. Automated Root-Cause Analysis (`app.py`)
- **Runbook #AUTH-01**: Extracts attacker IPs from log messages via regex, generates WAF/Nginx deny rules, rate-limiting commands, and compromised account audit queries
- **Runbook #DB-01**: Connection pool diagnostics (HikariCP/pgBouncer), idle transaction termination SQL, Kubernetes rolling restart commands

### 5. Synthetic Attack Traffic Generator (`generator/log_generator.py`)
- 5 microservice profiles with realistic latency distributions
- 4 controllable scenarios: `normal`, `brute_force_401`, `db_pool_leak_500`, `mixed_storm`
- Isolated ground-truth `is_attack` metadata (zero data leakage) for blind Precision/Recall/F1 benchmarking (`core/evaluator.py`)

---

## 🛡️ MITRE ATT&CK Threat Mapping

Every anomaly produced by `core/detector.py` is automatically mapped (via vectorized lookup in `core/mitre.py`, zero external dependencies) to its corresponding MITRE ATT&CK technique and tactic. Benign (`Normal`) rows receive the placeholder `—`.

| LogSentry Anomaly Class | Technique ID | Technique | Tactic |
|-------------------------|--------------|-----------|--------|
| `Auth / Brute-Force Pattern (401/403)` | `T1110` | Brute Force | Credential Access |
| `HTTP 5xx + Latency Spike` | `T1499.003` | Application Exhaustion Flood | Impact |
| `Server Error (HTTP 5xx)` | `T1499.004` | Application or System Exploitation | Impact |
| `High Latency Spike (Z-Score)` | `T1499` | Endpoint Denial of Service | Impact |
| `Multivariate Anomaly (Isolation Forest)` | `T1190` | Exploit Public-Facing Application | Initial Access |

Where mappings appear in the console (`app.py`):
- **Detected Anomaly Feed (Tab 1):** dedicated `MITRE ATT&CK` and `MITRE Tactic` columns, searchable by technique ID/name/tactic, and included in CSV exports.
- **MITRE ATT&CK Coverage (Tab 3):** aggregated summary table (`Technique ID`, `Technique`, `Tactic`, `Events`) sorted descending by event count (excluding `—`).
- **SRE Runbooks (Tab 3):** technique badges attached to incident headers — **`#AUTH-01`** (`T1110`) and **`#DB-01`** (`T1499.003`, `T1499.004`, `T1499`).

---

## 📊 ML Benchmark (Baseline vs Hybrid)

Reproducible blind evaluation executed with `core/evaluator.py` and `scripts/benchmark.py` (`--records 100000 --seed 42`, `z_threshold=3.0`, `contamination=0.15`, `attack_ratio=0.15` — ground-truth `is_attack` labels strictly withheld from parser and detector):

```bash
python scripts/benchmark.py
# Optional exports:
python scripts/benchmark.py --output benchmark_report.md
python scripts/benchmark.py --json
```

| Scenario | Records | Method | Precision | Recall | F1-Score | Parse (ms) | Detect (ms) | Peak RAM (MB) |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `brute_force_401` | 100,000 | Baseline MAD Z-Score | 0.0000 | 0.0000 | 0.0000 | 57.4 | 5004.7 | 39.11 |
| `brute_force_401` | 100,000 | Hybrid LogSentry | 0.8970 | 1.0000 | 0.9457 | 57.4 | 5004.7 | 39.11 |
| `db_pool_leak_500` | 100,000 | Baseline MAD Z-Score | 0.9386 | 1.0000 | 0.9683 | 57.3 | 5080.8 | 40.57 |
| `db_pool_leak_500` | 100,000 | Hybrid LogSentry | 0.9086 | 1.0000 | 0.9521 | 57.3 | 5080.8 | 40.57 |
| `mixed_storm` | 100,000 | Baseline MAD Z-Score | 0.8666 | 0.5000 | 0.6341 | 55.6 | 4936.2 | 38.88 |
| `mixed_storm` | 100,000 | Hybrid LogSentry | 0.9279 | 0.9953 | 0.9604 | 55.6 | 4936.2 | 38.88 |

> *Measurement note:* `Parse (ms)`, `Detect (ms)`, and `Peak RAM (MB)` reflect a single end-to-end pipeline run (`parse_logs` + `AnomalyDetector.detect`), from which predictions for both methods are extracted. `Peak RAM (MB)` reports peak Python heap allocations measured via stdlib `tracemalloc` (MiB).

> **Engineering Takeaway:** Pure latency Z-Score fails completely (`F1 = 0.0000`) on low-latency `401/403` brute-force attacks and misses half of a combined `mixed_storm` (`Recall = 0.5000`). Hybrid LogSentry delivers a **`+0.3263` F1 gain** on `mixed_storm` (`0.6341` → `0.9604`) and **`F1 = 0.9457`** on `brute_force_401` (vs `0.0000` baseline) while maintaining a lightweight footprint of **~39–41 MB peak Python RAM** and **~5 s total detection time** across **100,000 events**.

---

## ⚖️ Comparison: LogSentry vs ELK Stack vs Splunk

LogSentry is **not** a drop-in replacement for distributed enterprise SIEM clusters. ELK Stack and Splunk excel at horizontal scaling, multi-node clustering, petabyte/terabyte-scale indexed retention, RBAC, and broad commercial connector ecosystems. LogSentry focuses on a different trade-off: rapid, zero-egress, single-node incident triage and ML anomaly detection.

| Dimension | LogSentry | ELK Stack | Splunk Enterprise |
|-----------|-----------|-----------|-------------------|
| **Horizontal Scaling & Clustering** | Single-node in-memory (`:memory:` DuckDB) | Native multi-node sharding & clustering | Native distributed indexers & search heads |
| **Long-Term Terabyte Retention** | Out of scope (session / file-based) | Strong (ILM, hot/warm/cold/frozen tiers) | Strong (SmartStore, indexed buckets) |
| **Enterprise SIEM Ecosystem** | Focused SRE console + MITRE runbooks | Broad (Beats, Logstash, Elastic Security) | Extensive (Apps, SOAR, enterprise RBAC) |
| **Air-Gapped Autonomy** | Strict zero-egress (0 bytes outbound) | Possible, requires offline mirroring | Possible, requires offline setup |
| **Licensing & Cost** | **$0** (MIT, no ingestion caps) | Free tier + paid Elastic subscriptions | Commercial per-GB/workload licensing |
| **Deployment Time** | 1 command (`docker-compose up --build` or `START_LOGSENTRY.bat`) | Multi-service cluster orchestration | Multi-component deployment & tuning |
| **Built-in ML + MITRE + SQL** | Yes (Z-Score + Isolation Forest + MITRE ATT&CK + DuckDB SQL) | Paid ML tiers / separate rules | Paid MLTK / Enterprise Security add-ons |
| **Resource Footprint (100k events)** | **~39–41 MB** peak Python RAM, no JVM | High (JVM heap for Elasticsearch/Logstash) | High (indexer/search head infrastructure) |

---

## 🖥 Interface Preview

| Main Screen: Anomaly Detection Feed | Anomaly Analysis Space |
|:---:|:---:|
| ![Dashboard Overview](docs/dashboard.png) | ![Anomaly Space](docs/anomalies.png) |

> *The dark-green cyberpunk theme is designed for low-light SOC environments to reduce eye strain during extended incident response sessions.*

---

## 🚀 Quickstart

### Option A: Local (recommended for development)

```bash
# Clone the repository
git clone https://github.com/kovbasukhikita-oss/LogSentry.git
cd LogSentry

# Create virtual environment and install dependencies
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
# .venv\Scripts\activate         # Windows

pip install -r requirements.txt

# Launch the dashboard
streamlit run app.py --server.port=8501
```

### Option B: Docker (one command)

```bash
docker-compose up --build
```

Then open **http://localhost:8501** in your browser.

### Option C: Windows One-Click (USB deployment)

Double-click `START_LOGSENTRY.bat` — it automatically creates a virtual environment, installs dependencies from the offline cache, and launches the dashboard.

---

## 📁 Project Structure

```
LogSentry/
├── app.py                      # Streamlit dashboard (anomaly feed, telemetry, runbooks, SQL)
├── requirements.txt            # Python dependencies (6 packages)
├── Dockerfile                  # Production container (python:3.11-slim)
├── docker-compose.yml          # Single-service orchestration
├── START_LOGSENTRY.bat         # Windows one-click launcher with offline fallback
├── .gitignore
├── README.md
│
├── core/                       # Processing engine
│   ├── __init__.py
│   ├── parser.py               # Universal log parser & format sniffer
│   ├── mitre.py                # MITRE ATT&CK threat & runbook mapping
│   ├── detector.py             # Hybrid ML anomaly detection (Z-Score + Isolation Forest)
│   ├── evaluator.py            # Blind Precision / Recall / F1 evaluator & profiling
│   └── database.py             # DuckDB in-memory analytics & preset SQL queries
│
├── generator/                  # Testing utilities
│   ├── __init__.py
│   └── log_generator.py        # Synthetic microservice log generator (4 scenarios)
│
├── scripts/                    # CLI utilities & quality gate
│   ├── benchmark.py            # Reproducible 100k-row CLI benchmark (Markdown/JSON)
│   └── check_gate.py           # Cross-platform quality gate (ruff, pytest, smoke-import)
│
├── tests/                      # Automated unit test suite (pytest)
│   ├── conftest.py
│   ├── test_parser.py
│   ├── test_mitre.py
│   ├── test_detector.py
│   ├── test_benchmark.py
│   └── test_database.py
│
├── .github/workflows/ci.yml    # GitHub Actions CI pipeline
│
└── docs/                       # Documentation assets
    ├── dashboard.png            # Dashboard screenshot
    └── anomalies.png            # Anomaly visualization screenshot
```

---

## 🔬 Detection Model Details

### Schema Contract (Schema Lock)

Every record flowing through the pipeline is guaranteed to have exactly these 6 base columns:

| Column | Type | Description |
|--------|------|-------------|
| `timestamp` | `datetime64[us, UTC]` | Event timestamp, sorted ascending, no NaT |
| `service` | `str` | Microservice name, hostname, or source IP |
| `level` | `str` | `DEBUG` / `INFO` / `WARN` / `ERROR` / `CRITICAL` |
| `status_code` | `int64` | HTTP response code (200, 401, 500, etc.) |
| `response_time_ms` | `float64` | Response latency in milliseconds, no NaN/Inf |
| `message` | `str` | Event payload, URI, or stack trace |

After detection, 8 additional columns are appended:

| Column | Type | Description |
|--------|------|-------------|
| `z_score` | `float64` | Robust statistical deviation (≥ 0, rounded to 2 decimals) |
| `iforest_pred` | `int64` | Isolation Forest prediction (-1 = anomaly, 1 = normal) |
| `anomaly_score` | `float64` | Normalized anomaly severity (0.0 – 100.0) |
| `is_anomaly` | `bool` | Composite anomaly flag |
| `anomaly_reason` | `str` | Root-cause classification (one of 6 categories) |
| `mitre_id` | `str` | MITRE ATT&CK technique ID (e.g. `T1110`, `T1499.003`, or `—`) |
| `mitre_technique` | `str` | MITRE ATT&CK technique name (or `—` for `Normal`) |
| `mitre_tactic` | `str` | MITRE ATT&CK tactic (or `—` for `Normal`) |

### Anomaly Classification Categories

1. `Normal` — No anomaly detected
2. `High Latency Spike (Z-Score)` — Statistical outlier in response time
3. `Auth / Brute-Force Pattern (401/403)` — Authentication attack cluster
4. `Server Error (HTTP 5xx)` — Backend failure without latency spike
5. `HTTP 5xx + Latency Spike` — Combined backend failure with degradation
6. `Multivariate Anomaly (Isolation Forest)` — Complex multi-dimensional outlier

---

## 📂 Supported Log Formats

| Format | Detection Method | Example |
|--------|-----------------|---------|
| **CSV / TSV** | Automatic delimiter detection | `timestamp,service,level,status_code,...` |
| **JSON** | Array, nested object, or single record | `[{"timestamp": "...", "service": "..."}]` |
| **NDJSON** | Line-by-line JSON parsing | `{"ts": "...", "svc": "..."}` |
| **Nginx / Apache** | Compiled regex (`_RE_NGINX`) | `127.0.0.1 - - [10/Oct/2026:...] "GET /api..." 200 1234` |
| **Structured App** | Compiled regex (`_RE_APP`) | `2026-10-15 14:22:01 [ERROR] [payment-gw] status=502 latency=1420ms` |
| **Syslog RFC-3164** | Compiled regex (`_RE_SYSLOG3164`) | `<134>Oct 15 14:22:01 host app[pid]: message` |
| **Syslog RFC-5424** | Compiled regex (`_RE_SYSLOG5424`) | `<134>1 2026-10-15T14:22:01Z host app - - - message` |
| **Freeform Text** | Heuristic extraction | Any line with extractable datetime, level, or HTTP code |

---

## 🛠 Tech Stack

| Component | Technology | Role |
|-----------|-----------|------|
| **Language** | Python 3.11+ | Core runtime |
| **ML Engine** | Scikit-learn (`IsolationForest`) | Multivariate anomaly detection |
| **Statistics** | NumPy + Pandas | Vectorized Z-Score, MAD, rolling windows |
| **Analytics DB** | DuckDB (in-memory) | Sub-5ms columnar SQL queries |
| **Visualization** | Plotly + Streamlit | Interactive cyber-themed dashboard |
| **Containerization** | Docker + docker-compose | One-command deployment |

---

## 📄 License

This project is released under the [MIT License](LICENSE).

---

<div align="center">

**Built with precision for infrastructure defense.**

*LogSentry — because every anomaly tells a story.*

</div>
