"""Unit tests for the offline Loghub benchmark CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT_DIR / "scripts" / "benchmark_loghub.py"

SAMPLE_OPENSSH_LOG = """\
Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186
Dec 10 06:55:46 LabSZ sshd[24200]: input_userauth_request: invalid user webmaster [preauth]
Dec 10 06:55:48 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=173.234.31.186
Dec 10 06:55:50 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
Dec 10 06:55:52 LabSZ sshd[24200]: Connection closed by 173.234.31.186 [preauth]
Dec 10 07:01:10 LabSZ sshd[24210]: Accepted publickey for admin from 10.0.0.5 port 51234 ssh2
Dec 10 07:01:11 LabSZ sshd[24210]: pam_unix(sshd:session): session opened for user admin by (uid=0)
Dec 10 07:02:01 LabSZ sshd[24215]: Failed password for root from 198.51.100.12 port 40112 ssh2
Dec 10 07:02:02 LabSZ sshd[24215]: Failed password for root from 198.51.100.12 port 40113 ssh2
Dec 10 07:02:03 LabSZ sshd[24215]: Failed password for root from 198.51.100.12 port 40114 ssh2
Dec 10 07:02:04 LabSZ sshd[24215]: Failed password for root from 198.51.100.12 port 40115 ssh2
Dec 10 07:02:05 LabSZ sshd[24215]: Connection reset by 198.51.100.12 port 40115 [preauth]
"""

SAMPLE_APACHE_LOG = """\
127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "curl/8.0" 0.012
203.0.113.10 - - [10/Oct/2026:13:55:37 +0000] "POST /login HTTP/1.1" 401 256 "-" "python-requests" 0.045
203.0.113.10 - - [10/Oct/2026:13:55:38 +0000] "POST /login HTTP/1.1" 401 256 "-" "python-requests" 0.044
203.0.113.10 - - [10/Oct/2026:13:55:39 +0000] "POST /login HTTP/1.1" 401 256 "-" "python-requests" 0.046
203.0.113.10 - - [10/Oct/2026:13:55:40 +0000] "GET /api/orders HTTP/1.1" 500 512 "-" "Mozilla/5.0" 1.850
192.0.2.20 - - [10/Oct/2026:13:55:41 +0000] "GET /health HTTP/1.1" 200 64 "-" "kube-probe" 0.002
192.0.2.20 - - [10/Oct/2026:13:55:42 +0000] "GET /health HTTP/1.1" 200 64 "-" "kube-probe" 0.003
192.0.2.20 - - [10/Oct/2026:13:55:43 +0000] "GET /metrics HTTP/1.1" 200 4096 "-" "Prometheus" 0.009
"""


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def test_benchmark_loghub_missing_file_prints_instructions(tmp_path: Path) -> None:
    missing_file = tmp_path / "does_not_exist.log"
    proc = _run_cli("--input", str(missing_file), "--dataset", "openssh")

    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "Traceback" not in proc.stdout
    assert "https://github.com/logpai/loghub" in proc.stderr
    assert "OpenSSH" in proc.stderr


def test_benchmark_loghub_runs_on_fixture_and_prints_markdown(tmp_path: Path) -> None:
    log_file = tmp_path / "openssh_sample.log"
    log_file.write_text(SAMPLE_OPENSSH_LOG, encoding="utf-8")

    proc = _run_cli(
        "--input",
        str(log_file),
        "--dataset",
        "openssh",
        "--limit",
        "10",
    )

    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert "### Loghub Real-World Benchmark" in proc.stdout
    assert "| Dataset | Rows | Rows/sec | Parse (ms) | Detect (ms) | Peak RAM (MB) |" in proc.stdout
    assert "| `openssh` | 10 |" in proc.stdout
    assert "MITRE ATT&CK Distribution" in proc.stdout


def test_benchmark_loghub_exports_valid_sarif(tmp_path: Path) -> None:
    log_file = tmp_path / "apache_sample.log"
    log_file.write_text(SAMPLE_APACHE_LOG, encoding="utf-8")
    sarif_file = tmp_path / "reports" / "apache.sarif.json"

    proc = _run_cli(
        "--input",
        str(log_file),
        "--dataset",
        "apache",
        "--limit",
        "50",
        "--export-sarif",
        str(sarif_file),
    )

    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert sarif_file.is_file()
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif.get("version") == "2.1.0"
    assert isinstance(sarif.get("runs"), list)
    assert len(sarif["runs"]) == 1
    assert "results" in sarif["runs"][0]
