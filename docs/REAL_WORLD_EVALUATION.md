# Real-World Evaluation on Loghub Datasets

This document describes the reproducible, strictly **Air-Gapped** methodology for evaluating LogSentry on real-world system log datasets from [Loghub](https://github.com/logpai/loghub).

No datasets are bundled in this repository and no scripts perform network downloads. All local dataset files should be stored under `data/loghub/`, which is ignored by Git.

## Citation

If you use Loghub datasets in benchmarking or research, cite:

> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, and Michael R. Lyu. *"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics."* In **Proceedings of the 34th IEEE International Symposium on Software Reliability Engineering (ISSRE)**, 2023.

Dataset repository: <https://github.com/logpai/loghub>

## Methodology

1. Download one or more target datasets manually from <https://github.com/logpai/loghub>:
   - **OpenSSH** (`openssh`) — SSH authentication and intrusion attempts
   - **Apache** (`apache`) — web server access/error logs
   - **Linux** (`linux`) — syslog events from a Linux server
   - **BGL** (`bgl`) — Blue Gene/L supercomputer system logs
2. Extract the raw `.log` files into `data/loghub/` (for example, `data/loghub/OpenSSH.log`).
3. Run the offline benchmark CLI:

```bash
python scripts/benchmark_loghub.py \
  --input data/loghub/OpenSSH.log \
  --dataset openssh \
  --limit 50000 \
  --export-sarif data/loghub/openssh.sarif.json
```

### Telemetry Collected

- **Rows:** Number of parsed log records (capped by `--limit`, default `50000`).
- **Rows/sec:** End-to-end throughput calculated as `rows / ((parse_ms + detect_ms) / 1000)`.
- **Parse (ms):** Wall-clock latency of `core.parser.parse_logs(..., extract_templates=True)` measured via `time.perf_counter()`.
- **Detect (ms):** Wall-clock latency of `core.detector.detect_anomalies(...)` measured via `time.perf_counter()`.
- **Peak RAM (MB):** Peak traced Python heap allocation across parsing and detection via `tracemalloc` (in MiB).
- **Unique Templates:** Count of distinct `template_id` values extracted by the Drain parser.
- **Anomalies:** Total rows flagged with `is_anomaly == True`.
- **MITRE ATT&CK Distribution:** Counts of mapped `mitre_id` values among detected anomalies.
- **SARIF v2.1.0 Export (optional):** Written to `--export-sarif` via `core.reporter.export_sarif(...)` for SecOps tooling interoperability.

## Benchmark Environment

All measurements below were collected offline on a single workstation using `scripts/benchmark_loghub.py` (`--limit 50000`, default `detect_anomalies` settings: `z_threshold=3.0`, `contamination=0.05`):

- **OS:** Windows 11 Pro (`10.0.22631`, 64-bit)
- **CPU:** Intel(R) Core(TM) i7-9700F CPU @ 3.00GHz
- **RAM:** 15.9 GB
- **Python:** `3.14.7`
- **Dataset Source:** Official Zenodo Loghub archive (<https://zenodo.org/records/8196385>, mirroring <https://github.com/logpai/loghub>):
  - `SSH.log` — 655,147 non-empty lines (70.02 MB; first 50,000 benchmarked)
  - `Apache.log` — 56,482 non-empty lines (4.90 MB; first 50,000 benchmarked)
  - `Linux.log` — 25,567 non-empty lines (2.24 MB; entire file benchmarked)
  - `BGL.log` — 4,747,963 non-empty lines (708.76 MB; first 50,000 benchmarked)

## Benchmark Results

Measured outputs copied from `scripts/benchmark_loghub.py`:

| Dataset | Rows | Rows/sec | Parse (ms) | Detect (ms) | Peak RAM (MB) | Unique Templates | Anomalies | MITRE ATT&CK Distribution |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `openssh` | 50,000 | 9,505.7 | 3633.1 | 1626.9 | 38.14 | 30 | 2,481 | T1190: 2480, T1499.004: 1 |
| `apache` | 50,000 | 7,075.7 | 5455.5 | 1611.0 | 34.45 | 117 | 2,498 | T1499.004: 2179, T1190: 319 |
| `linux` | 25,567 | 7,417.3 | 1975.9 | 1471.1 | 20.36 | 377 | 1,277 | T1190: 1103, T1499.004: 163, T1499: 10, T1110: 1 |
| `bgl` | 50,000 | 5,250.9 | 7929.7 | 1592.5 | 36.61 | 21 | 1,262 | T1499.004: 1227, T1190: 35 |

> **SARIF Export Verification:** `--export-sarif data/loghub/openssh_report.sarif` produced a valid OASIS SARIF v2.1.0 artifact (`2,568,721` bytes, `$schema=urn:oasis:names:tc:sarif:2.1.0`, `6` rules, `2,481` results matching the detected `openssh` anomalies).

## Limitations & Trade-offs

- **Drain Template Density Varies ~35x Across Real Formats:** Repetitive daemon and supercomputer logs compress tightly (`bgl`: **21** templates / 50,000 rows ≈ 2,381 rows/template; `openssh`: **30** templates / 50,000 rows ≈ 1,667 rows/template), whereas Apache error logs yielded **117** templates (≈ 427 rows/template) and multi-daemon Linux syslog produced **377** templates across only 25,567 rows (≈ 68 rows/template).
- **Non-HTTP Authentication Logs Bias MITRE Mapping Toward `T1190`:** With default `contamination=0.05` and no HTTP `401`/`403` status codes in RFC-3164 SSH logs, `openssh` hit the ~5% Isolation Forest quantile budget (`2,481` anomalies, **4.96%**), and **2,480 / 2,481 (99.96%)** mapped to the generic multivariate category `T1190` instead of `T1110` (Brute Force). Similarly, `apache` (`2,498`, **5.00%**) and `linux` (`1,277`, **4.99%**) tracked the contamination rate, while `bgl` flagged **1,262** rows (**2.52%**, dominated by `T1499.004`: `1,227`). Adding protocol-aware text cues for SSH/PAM auth failures is a clear future improvement to improve `T1110` attribution on non-HTTP streams.
- **Parsing — Not ML Detection — Dominates Real-World Latency:** Unlike synthetic canonical benchmarks (where `parse_ms` is ~67–79 ms on 100k rows), raw Loghub text shifted the bottleneck to `core.parser.parse_logs`: `detect_ms` remained stable at **1,471–1,627 ms**, while `parse_ms` ranged from **1,975.9 ms** (`linux`, 25.6k lines) and **3,633.1 ms** (`openssh`) up to **5,455.5 ms** (`apache` error logs) and **7,929.7 ms** (`bgl`), yielding **5,250.9–9,505.7 rows/sec** end-to-end. Dedicated regex parsers for Apache error logs and BGL records (instead of heuristic fallback) would substantially raise ingestion throughput.
- **Bounded Python Memory Across Diverse Raw Inputs:** Peak traced Python heap (`tracemalloc`) stayed between **20.36 MB** (`linux`) and **38.14 MB** (`openssh`) even with Drain template extraction and full anomaly scoring active, keeping single-node air-gapped operation lightweight.

- **No Ground-Truth Intrusion Labels for All Datasets:** While BGL includes system-level failure tags, OpenSSH, Apache, and Linux raw logs do not provide complete line-by-line MITRE ATT&CK ground truth. Accordingly, this harness reports unsupervised telemetry (throughput, memory, template cardinality, anomaly volume, and MITRE distribution) rather than Precision/Recall/F1.
- **Schema Normalization Overhead:** Heterogeneous formats (e.g., BGL supercomputer records vs. RFC-3164 Syslog vs. Apache Combined access logs) are normalized into LogSentry's canonical schema. Formats without explicit HTTP status codes or latency fields rely on parser defaults, which shifts anomaly detection weight toward Isolation Forest behavioral features and Drain template novelty.
- **Python `tracemalloc` Scope:** `tracemalloc` captures Python heap allocations and excludes non-Python native buffers (e.g., internal C/NumPy arenas not routed through Python's allocator).
- **Sampling Cap (`--limit`):** Defaulting to `50,000` lines keeps single-node benchmarking fast and predictable, but may miss rare long-tail anomalies that appear later in multi-million-line Loghub archives.
- **Strict Air-Gapped Execution:** Dataset fetching is intentionally manual. No automated download fallback exists in order to preserve offline security guarantees.
