<div align="center">

# 🛡️ LogSentry v2.1

**Autonomous Air-Gapped Log Analytics, Drain Template Mining, Hybrid ML Anomaly Detection & Safe Incident Response Complex**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![CI Tests](https://github.com/kovbasukhikita-oss/LogSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/kovbasukhikita-oss/LogSentry/actions/workflows/ci.yml)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Scikit-learn](https://img.shields.io/badge/Scikit--learn-1.4+-F7931E?logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![DuckDB](https://img.shields.io/badge/DuckDB-0.10+-FFF000?logo=duckdb&logoColor=black)](https://duckdb.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

*A self-contained, zero-egress SRE & SOC platform that normalizes heterogeneous log streams, mines structural templates via pure-Python Drain, detects attacks through single-pass statistical + ML methods mapped to MITRE ATT&CK, tails live log files, and plans dry-run defensive actions — without sending a single byte to the cloud.*

</div>

---

## 📋 Table of Contents

- [Problem Statement](#-problem-statement)
- [System Architecture](#-system-architecture)
- [Key Engineering Features](#-key-engineering-features)
- [Drain Log Template Mining](#-drain-log-template-mining)
- [Real-Time Watch Agent & Safe Responder](#-real-time-watch-agent--safe-responder)
- [MITRE ATT&CK Threat Mapping](#-mitre-attck-threat-mapping)
- [ML Benchmark (v1.0 vs v2.0 — 100,000 Events)](#-ml-benchmark-v10-vs-v20--100000-events)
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

**LogSentry v2.0** solves this by combining universal log normalization, Drain template clustering, per-service statistical profiling, and single-pass `float32` Isolation Forest detection — operating entirely inside an air-gapped perimeter.

---

## 🏗 System Architecture

```mermaid
flowchart LR
    A["📁 Raw / Live Logs\n(.log / .json / .csv\n/ Syslog / Nginx)"] --> B["🔍 Format Sniffer\n& Drain Miner\n(core/parser.py + drain.py)"]
    B --> C["📐 Schema Lock\n6 Base + 2 Drain\nColumns"]
    C --> D["📊 Level 1:\nFactorized MAD\nZ-Score"]
    D --> E["🤖 Level 2:\nSingle-Pass float32\nIsolation Forest"]
    E --> F["🛡️ LUT Classifier\n& MITRE ATT&CK\n(core/mitre.py)"]
    F --> G["🗄️ DuckDB\nIn-Memory SQL\n(5 SRE Presets)"]
    F --> H["🔒 SafeResponder\nDry-Run & Audit\n(core/responder.py)"]
    G --> I["📊 Streamlit\nSOC Console"]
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
- **Format Sniffer** with cascading detection: JSON/NDJSON/JSONL → CSV/TSV → Regex text parsing
- **5 compiled regex engines**: Nginx/Apache Combined (extracting `bytes`, `user_agent`, and locale-safe ISO-8601 UTC timestamps), Structured App Logs, Syslog RFC-3164 & RFC-5424 (with `<PRI>` severity fallback `pri % 8` and deterministic UTC timestamps), Heuristic Fallback
- **36-alias column mapping** normalizes arbitrary field names (`ts`, `svc`, `client_ip`, `remote_addr`, `ip`, `severity`, `rt`, `duration_ms` → canonical schema) without column collisions
- Automatic unit conversion (seconds → milliseconds) and mutual field inference (`level` ↔ `status_code`)

### 2. Two-Stage Anomaly Detection (`core/detector.py` — Optimized v2.0 Engine)
- **Level 1 — Grouped Robust Z-Score**: `pd.factorize` per-service statistical deviation using Median Absolute Deviation (MAD), with classical mean/std fallback for zero-MAD edge cases and one-sided upward spike capture.
- **Level 2 — Single-Pass `float32` Isolation Forest**: Ensemble (`max_samples=min(64, n)`, `n_jobs=1`) operating on a preallocated `(n, 11)` `np.float32` matrix with `O(n)` `np.cumsum` sliding windows and single-pass `score_samples()` quantile thresholding:

  | # | Feature | Purpose |
  |---|---------|---------|
  | 1 | `response_time_ms` | Raw latency signal |
  | 2 | `z_score` | Statistical deviation from service baseline |
  | 3 | `is_5xx` | Binary server error flag |
  | 4 | `is_auth_err` | Combined authentication failure flag (`401` / `403`) |
  | 5 | `is_401` | Explicit HTTP `401 Unauthorized` flag |
  | 6 | `is_403` | Explicit HTTP `403 Forbidden` flag |
  | 7 | `rolling_auth_count` | `O(n)` sliding window (`w=10`) count of `401`/`403` failures |
  | 8 | `rolling_auth_rate` | `O(n)` sliding window (`w=10`) density of `401`/`403` failures |
  | 9 | `level_weight` | Ordinal severity (`DEBUG=0` → `CRITICAL=4`) |
  | 10 | `rolling_error_rate` | `O(n)` sliding window (`w=10`) overall `4xx`/`5xx` density |
  | 11 | `log1p(msg_length)` | Log-transformed message length for stacktrace detection |

- **Vectorized LUT classifier** maps integer reason codes `0..5` directly to `anomaly_reason` and MITRE ATT&CK columns (`mitre_id`, `mitre_technique`, `mitre_tactic`) with normalized `anomaly_score` (0–100).

### 3. Sub-5ms In-Memory SQL Analytics (`core/database.py`)
- DuckDB columnar engine with zero-copy DataFrame registration
- **5 preset SRE queries**: SLA percentiles (p50–p99), top anomalies, per-minute error timeline, heavy requests by Z-Score, and **Top Log Templates (Drain)**
- Full ANSI SQL interface for ad-hoc investigation

### 4. Automated Root-Cause Analysis, Dry-Run Responder & SecOps Reporting (`app.py`, `core/responder.py`, `core/reporter.py`)
- **Runbook #AUTH-01**: Extracts valid attacker IPv4 addresses, generates WAF/Nginx deny rules, rate-limiting commands, and compromised account audit queries
- **Runbook #DB-01**: Connection pool diagnostics (HikariCP/pgBouncer), idle transaction termination SQL, Kubernetes rollout checks
- **Multi-Format Incident Export (`core/reporter.py`)**: One-click export of anomalies, MITRE ATT&CK coverage, Drain templates, and dry-run actions into **JSON**, self-contained **Air-Gapped HTML** (strict `html.escape`, zero external URLs/CDN), and **OASIS SARIF v2.1.0** for SIEM / GitHub Code Scanning ingestion

### 5. Deterministic Synthetic Attack Traffic Generator (`generator/log_generator.py`)
- 5 microservice profiles with realistic latency distributions
- 4 controllable scenarios: `normal`, `brute_force_401`, `db_pool_leak_500`, `mixed_storm`
- **100% seed-locked determinism**: Fixed UTC timestamp anchor when `seed` is specified eliminates wall-clock interleaving drift across benchmark runs; isolated ground-truth `is_attack` metadata guarantees zero data leakage (`core/evaluator.py`)

---

## 🧩 Drain Log Template Mining

`core/drain.py` implements a zero-dependency, pure-Python **Drain** prefix-tree template miner integrated directly into `parse_logs()`:

- **Compiled Pre-Masking**: Normalizes timestamps (`<TS>`), UUIDs (`<UUID>`), IPv4 addresses (`<IP>`), URL query values (`?key=<*>`), transaction/hex identifiers (`0x...`, `txn_...` → `<HEX>`), and numeric durations/codes (`1420ms`, `502` → `<NUM>`).
- **Fixed-Depth Prefix Tree**: Routes messages by token length and leading structural tokens (`depth=4`, `sim_threshold=0.5`, bounded by `max_clusters=2000`), merging variable positions into `<*>`.
- **Two-Phase Unique Deduplication**: `parse_logs()` factorizes unique raw messages first, runs Drain once per distinct string, and maps converged `(template_id, log_template)` pairs back via NumPy lookup tables — processing **100,000 rows in ~67–79 ms total parse time**!

---

## 📡 Real-Time Watch Agent & Safe Responder

LogSentry v2.0 ships a background streaming CLI agent (`scripts/watch_agent.py`) backed by `core/stream.py` and `core/responder.py`:

- **Incremental `FileTailer`**: Tracks byte offsets across polls, buffers incomplete lines lacking a trailing newline, and automatically resets on log rotation/truncation (`file_size < offset`).
- **Bounded `StreamWindowProcessor`**: Retains a sliding baseline window of `window_size` events (`O(window)` RAM) while emitting `StreamAlert` records strictly for newly appended lines.
- **`SafeResponder(dry_run=True)`**: Generates deduplicated defensive actions (`#AUTH-01`, `#DB-01`, `#APP-01`), validates service identifiers against `^[A-Za-z0-9_.-]+$` to prevent command injection, writes optional UTF-8 JSONL audit trails, and **never invokes `subprocess`** (`dry_run=False` raises `PermissionError` without explicit opt-in).
- **Air-Gapped `WebhookNotifier(enabled=False)`**: Strictly disabled by default (zero outbound network calls). When explicitly opted in via `--enable-webhook`, permits only `http://` and `https://` schemes.

```bash
# Continuous real-time monitoring with atomic JSON status snapshot for Streamlit UI:
python scripts/watch_agent.py \
  --file /var/log/nginx/access.log \
  --state-output watch_status.json \
  --audit-log responder_audit.jsonl

# Single-shot drain mode (process available lines and exit 0):
python scripts/watch_agent.py --file app.log --once --state-output watch_status.json
```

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
- **Detected Anomaly Feed (Tab 1):** dedicated `Template ID`, `MITRE ATT&CK`, and `MITRE Tactic` columns, searchable by template/technique/tactic, and included in CSV exports.
- **MITRE ATT&CK Coverage (Tab 3):** aggregated summary table (`Technique ID`, `Technique`, `Tactic`, `Events`) sorted descending by event count (excluding `—`).
- **SRE Runbooks & Safe Responder (Tab 3):** technique badges attached to incident headers — **`#AUTH-01`** (`T1110`) and **`#DB-01`** (`T1499.003`, `T1499.004`, `T1499`) — plus live dry-run remediation previews.

---

## 📊 ML Benchmark (v1.0 vs v2.0 — 100,000 Events)

Reproducible blind evaluation executed with `core/evaluator.py` and `scripts/benchmark.py` (`--records 100000 --seed 42`, `z_threshold=3.0`, `contamination=0.15`, `attack_ratio=0.15` — ground-truth `is_attack` labels strictly withheld from parser and detector):

```bash
python scripts/benchmark.py
# Optional exports:
python scripts/benchmark.py --output benchmark_report.md
python scripts/benchmark.py --json
```

### LogSentry v2.0 Full Pipeline Results (with Drain Template Mining Enabled)

| Scenario | Records | Method | Precision | Recall | F1-Score | Parse (ms) | Detect (ms) | Peak RAM (MB) |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `brute_force_401` | 100,000 | Baseline MAD Z-Score | 0.0000 | 0.0000 | 0.0000 | 78.9 | 2043.5 | 21.56 |
| `brute_force_401` | 100,000 | Hybrid LogSentry | 0.8993 | 0.9837 | 0.9396 | 78.9 | 2043.5 | 21.56 |
| `db_pool_leak_500` | 100,000 | Baseline MAD Z-Score | 0.9386 | 1.0000 | 0.9683 | 66.6 | 1784.7 | 21.48 |
| `db_pool_leak_500` | 100,000 | Hybrid LogSentry | 0.9216 | 1.0000 | 0.9592 | 66.6 | 1784.7 | 21.48 |
| `mixed_storm` | 100,000 | Baseline MAD Z-Score | 0.8666 | 0.5000 | 0.6341 | 76.6 | 1964.7 | 21.46 |
| `mixed_storm` | 100,000 | Hybrid LogSentry | 0.9285 | 1.0000 | 0.9629 | 76.6 | 1964.7 | 21.46 |

### Engine Evolution: v1.0 vs v2.0 (100,000 Events, `seed=42`, under `tracemalloc`)

| Scenario | v1.0 Detect (ms) | v2.0 Detect (ms) | Speedup | v1.0 Peak RAM (MB) | v2.0 Peak RAM (MB)* | RAM Reduction | v1.0 F1 | v2.0 F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `brute_force_401` | 5004.7 | **2043.5** *(1771.1 M2-01)* | **2.45x–2.83x** | 39.11 | **21.56** *(18.50 ML-only)* | **-44.9%** | 0.9457 | **0.9396–0.9466** |
| `db_pool_leak_500` | 5080.8 | **1784.7** | **2.85x** | 40.57 | **21.48** *(18.42 ML-only)* | **-47.1%** | 0.9521 | **0.9592** |
| `mixed_storm` | 4936.2 | **1964.7** *(1756.8 M2-01)* | **2.51x–2.81x** | 38.88 | **21.46** *(18.40 ML-only)* | **-44.8%** | 0.9604 | **0.9629** |

> *Measurement note:* `Parse (ms)`, `Detect (ms)`, and `Peak RAM (MB)` reflect a single end-to-end pipeline run (`parse_logs` with Drain template mining + `AnomalyDetector.detect`), measured under stdlib `tracemalloc` (MiB). Minor run-to-run variation (`±0.003` F1 on `brute_force_401`) reflects wall-clock `Timestamp.now()` interleaving inside the synthetic log generator.

> **Engineering Takeaway:** Pure latency Z-Score fails completely (`F1 = 0.0000`) on low-latency `401/403` brute-force attacks and misses half of a combined `mixed_storm` (`Recall = 0.5000`). LogSentry v2.0 delivers a **`+0.3288` F1 gain** on `mixed_storm` (`0.6341` → `0.9629`), mines Drain templates in **~67–79 ms** for 100,000 events, accelerates ML detection by **~2.5x–2.85x**, and cuts peak Python RAM nearly in half to **~21.5 MB**.

### Real-World Evaluation (Loghub)

Offline measurements on real system logs from [Loghub](https://github.com/logpai/loghub) (Zhu et al., IEEE ISSRE 2023) using `scripts/benchmark_loghub.py --limit 50000` (see full methodology, environment specs, and trade-off analysis in [docs/REAL_WORLD_EVALUATION.md](docs/REAL_WORLD_EVALUATION.md)):

| Dataset | Rows | Rows/sec | Parse (ms) | Detect (ms) | Peak RAM (MB) | Unique Templates | Anomalies | MITRE ATT&CK Distribution |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `openssh` | 50,000 | 9,505.7 | 3633.1 | 1626.9 | 38.14 | 30 | 2,481 | T1190: 2480, T1499.004: 1 |
| `apache` | 50,000 | 7,075.7 | 5455.5 | 1611.0 | 34.45 | 117 | 2,498 | T1499.004: 2179, T1190: 319 |
| `linux` | 25,567 | 7,417.3 | 1975.9 | 1471.1 | 20.36 | 377 | 1,277 | T1190: 1103, T1499.004: 163, T1499: 10, T1110: 1 |
| `bgl` | 50,000 | 5,250.9 | 7929.7 | 1592.5 | 36.61 | 21 | 1,262 | T1499.004: 1227, T1190: 35 |

---

## ⚖️ Comparison: LogSentry vs ELK Stack vs Splunk

LogSentry is **not** a drop-in replacement for distributed enterprise SIEM clusters. ELK Stack and Splunk excel at horizontal scaling, multi-node clustering, petabyte/terabyte-scale indexed retention, RBAC, and broad commercial connector ecosystems. LogSentry focuses on a different trade-off: rapid, zero-egress, single-node incident triage and ML anomaly detection.

| Dimension | LogSentry v2.0 | ELK Stack | Splunk Enterprise |
|-----------|----------------|-----------|-------------------|
| **Horizontal Scaling & Clustering** | Single-node in-memory (`:memory:` DuckDB) | Native multi-node sharding & clustering | Native distributed indexers & search heads |
| **Long-Term Terabyte Retention** | Out of scope (session / file / bounded stream) | Strong (ILM, hot/warm/cold/frozen tiers) | Strong (SmartStore, indexed buckets) |
| **Enterprise SIEM Ecosystem** | Focused SRE console + MITRE + dry-run responder | Broad (Beats, Logstash, Elastic Security) | Extensive (Apps, SOAR, enterprise RBAC) |
| **Air-Gapped Autonomy** | Strict zero-egress (0 bytes outbound by default) | Possible, requires offline mirroring | Possible, requires offline setup |
| **Licensing & Cost** | **$0** (MIT, no ingestion caps) | Free tier + paid Elastic subscriptions | Commercial per-GB/workload licensing |
| **Deployment Time** | 1 command (`docker-compose up --build` or `START_LOGSENTRY.bat`) | Multi-service cluster orchestration | Multi-component deployment & tuning |
| **Built-in Drain + ML + MITRE + SQL** | Yes (Drain + Z-Score + Isolation Forest + MITRE + DuckDB) | Paid ML tiers / separate Logstash pipelines | Paid MLTK / Enterprise Security add-ons |
| **Resource Footprint (100k events)** | **~21.5 MB** peak Python RAM, no JVM | High (JVM heap for Elasticsearch/Logstash) | High (indexer/search head infrastructure) |

---

## 🖥 Interface Preview

| Main Screen: Anomaly Detection Feed | Anomaly Analysis Space |
|:---:|:---:|
| ![Dashboard Overview](docs/dashboard.png) | ![Anomaly Space](docs/anomalies.png) |

> *The dark-slate cyberpunk theme is designed for low-light SOC environments to reduce eye strain during extended incident response sessions.*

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
├── app.py                      # Streamlit SOC console v2.0 (Drain, MITRE, Responder, SQL)
├── requirements.txt            # Python dependencies (6 packages)
├── pyproject.toml              # Pinned Ruff linter configuration (py311)
├── Dockerfile                  # Production container (python:3.11-slim, Air-Gapped ENV)
├── .dockerignore               # Container build exclusions
├── docker-compose.yml          # Single-service orchestration
├── START_LOGSENTRY.bat         # Windows one-click launcher with offline fallback
├── .gitignore
├── README.md
│
├── core/                       # Processing & ML engine
│   ├── __init__.py
│   ├── drain.py                # Pure-Python Drain log template miner
│   ├── parser.py               # Universal log parser, format sniffer & Drain enrichment
│   ├── mitre.py                # MITRE ATT&CK threat & runbook mapping
│   ├── detector.py             # Optimized single-pass float32 ML anomaly detector
│   ├── evaluator.py            # Blind Precision / Recall / F1 evaluator & RAM profiler
│   ├── database.py             # DuckDB in-memory analytics & 5 preset SQL queries
│   ├── stream.py               # Incremental FileTailer & bounded StreamWindowProcessor
│   ├── responder.py            # Dry-run SafeResponder & opt-in WebhookNotifier
│   └── reporter.py             # Incident report exporter (JSON, Air-Gapped HTML, SARIF 2.1.0)
│
├── generator/                  # Testing utilities
│   ├── __init__.py
│   └── log_generator.py        # Deterministic synthetic log generator (4 scenarios)
│
├── scripts/                    # CLI utilities & quality gate
│   ├── benchmark.py            # Reproducible 100k-row CLI benchmark (Markdown/JSON)
│   ├── watch_agent.py          # Real-time log tailing & dry-run responder CLI agent
│   └── check_gate.py           # Cross-platform quality gate (ruff, pytest, smoke-import)
│
├── tests/                      # Automated test suite (pytest, 0 warnings)
│   ├── conftest.py
│   ├── test_drain.py
│   ├── test_parser.py
│   ├── test_mitre.py
│   ├── test_detector.py
│   ├── test_benchmark.py
│   ├── test_database.py
│   ├── test_stream_responder.py
│   ├── test_e2e_v2.py
│   └── test_v21_secops.py
│
├── .github/workflows/ci.yml    # GitHub Actions CI pipeline
│
└── docs/                       # Documentation assets
    ├── dashboard.png            # Dashboard screenshot
    └── anomalies.png            # Anomaly visualization screenshot
```

---

## 🔬 Detection Model Details

### Schema Contract (Schema Lock + Enriched Pipeline)

Every record flowing through the pipeline is guaranteed to have these **6 base canonical columns** (`CANONICAL_COLUMNS`):

| Column | Type | Description |
|--------|------|-------------|
| `timestamp` | `datetime64[us, UTC]` | Event timestamp, sorted ascending, no NaT |
| `service` | `str` | Microservice name, hostname, or source IP |
| `level` | `str` | `DEBUG` / `INFO` / `WARN` / `ERROR` / `CRITICAL` |
| `status_code` | `int64` | HTTP response code (200, 401, 500, etc.) |
| `response_time_ms` | `float64` | Response latency in milliseconds, no NaN/Inf |
| `message` | `str` | Event payload, URI, or stack trace |

During `parse_logs(..., extract_templates=True)`, **2 Drain template columns** are attached:

| Column | Type | Description |
|--------|------|-------------|
| `template_id` | `str` | Deterministic Drain cluster ID (`TPL-0001`, `TPL-0002`, ...) |
| `log_template` | `str` | Structural log pattern with masked variables (`<IP>`, `<NUM>`, `<HEX>`, `<*>`) |

After `AnomalyDetector.detect()`, **8 ML & MITRE ATT&CK columns** are appended (16 total columns in DuckDB `logs`):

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
| **Freeform Text** | Heuristic extraction + Drain mining | Any line with extractable datetime, level, or HTTP code |

---

## 🛠 Tech Stack

| Component | Technology | Role |
|-----------|-----------|------|
| **Language** | Python 3.11+ | Core runtime |
| **Template Miner** | Pure-Python Drain (`core/drain.py`) | Prefix-tree log clustering & variable masking |
| **ML Engine** | Scikit-learn (`IsolationForest`) | Single-pass `float32` multivariate anomaly detection |
| **Statistics** | NumPy + Pandas | Vectorized MAD Z-Score, `np.cumsum`, LUT classification |
| **Analytics DB** | DuckDB (in-memory) | Sub-5ms columnar SQL queries (5 SRE presets) |
| **Streaming & Response** | `core/stream.py` + `core/responder.py` | Incremental file tailer & dry-run remediation planner |
| **Visualization** | Plotly + Streamlit | Interactive Dark-Slate SOC dashboard |
| **Containerization** | Docker + docker-compose | One-command air-gapped deployment |

---

## 📄 License

This project is released under the [MIT License](LICENSE).

---

<div align="center">

**Built with precision for infrastructure defense.**

*LogSentry — because every anomaly tells a story.*

</div>
