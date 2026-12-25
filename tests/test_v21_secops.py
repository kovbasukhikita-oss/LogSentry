"""Unit tests for LogSentry v2.1 (SecOps parser hardening, JSON/HTML/SARIF reports, determinism)."""

from __future__ import annotations

import json
import time
import warnings

import pandas as pd

from core.detector import detect_anomalies
from core.evaluator import evaluate_detector
from core.parser import parse_logs
from core.reporter import export_html, export_json, export_sarif
from generator.log_generator import generate_logs_with_ground_truth


def test_nginx_combined_extracts_bytes_user_agent_and_utc_timestamp_without_warnings() -> None:
    nginx_text = (
        '203.0.113.7 - alice [10/Oct/2026:13:55:36 -0700] "GET /api/v1/items HTTP/1.1" 200 4096 "-" "Mozilla/5.0 (X11)" 0.030\n'
        '198.51.100.9 - - [10/Oct/2026:20:55:40 +0000] "HEAD /healthz HTTP/1.1" 403 - "-" "-"'
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        df = parse_logs(nginx_text, filename="nginx.log")

    assert len(caught) == 0, f"Unexpected warnings: {[str(w.message) for w in caught]}"
    assert len(df) == 2
    # 13:55:36 -0700 == 20:55:36 UTC (< 20:55:40 UTC)
    assert df["timestamp"].iloc[0] == pd.Timestamp("2026-10-10T20:55:36Z")
    assert "bytes=4096" in df["message"].iloc[0]
    assert 'ua="Mozilla/5.0 (X11)"' in df["message"].iloc[0]
    assert "bytes=-" in df["message"].iloc[1]
    assert 'ua="-"' in df["message"].iloc[1]


def test_syslog_pri_severity_fallback_and_rfc3164_rfc5424_zero_warnings() -> None:
    # PRI 130 -> 130 % 8 = 2 (CRITICAL); PRI 131 -> 3 (ERROR); PRI 132 -> 4 (WARN);
    # PRI 134 -> 6 (INFO); PRI 135 -> 7 (DEBUG)
    syslog_text = (
        "<130>Oct 15 14:22:01 edge-gw kernel: hardware watchdog reset triggered\n"
        "<131>Oct 15 14:22:02 db-node pgbouncer[88]: backend pool socket closed\n"
        "<132>1 2026-10-15T14:22:03Z cache-01 redis 12 - - memory high watermark\n"
        "<134>1 2026-10-15T14:22:04Z app-01 worker 44 - - job batch completed\n"
        "<135>Oct 15 14:22:05 app-01 worker[44]: heartbeat trace tick"
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        df = parse_logs(syslog_text, filename="syslog.log")

    assert len(caught) == 0, f"Unexpected warnings: {[str(w.message) for w in caught]}"
    assert df["level"].tolist() == ["CRITICAL", "ERROR", "WARN", "INFO", "DEBUG"]
    assert df["status_code"].iloc[0] == 500
    assert df["status_code"].iloc[3] == 200


def test_jsonl_client_ip_remote_addr_and_duration_ms_aliases() -> None:
    rows = [
        {
            "ts": "2026-10-15T10:00:01Z",
            "client_ip": "185.220.101.42",
            "status": 401,
            "duration_ms": 14.5,
            "msg": "POST /api/v1/auth/login",
        },
        {
            "ts": "2026-10-15T10:00:02Z",
            "remote_addr": "10.0.1.8",
            "status": 200,
            "duration_ms": 28.0,
            "msg": "GET /api/v1/orders",
        },
        # When explicit svc is also present alongside client_ip, svc wins without duplicate columns
        {
            "ts": "2026-10-15T10:00:03Z",
            "svc": "payment-gateway",
            "client_ip": "10.0.1.9",
            "status": 502,
            "latency": 1650.0,
            "msg": "Upstream timeout",
        },
    ]
    jsonl_text = "\n".join(json.dumps(r) for r in rows)
    df = parse_logs(jsonl_text, filename="stream.jsonl")

    assert len(df) == 3
    assert df["service"].tolist() == ["185.220.101.42", "10.0.1.8", "payment-gateway"]
    assert df["response_time_ms"].tolist() == [14.5, 28.0, 1650.0]
    assert df["level"].tolist() == ["WARN", "INFO", "ERROR"]


def test_reporter_json_html_xss_airgapped_and_sarif_v21() -> None:
    raw_df, _ = generate_logs_with_ground_truth(
        num_records=60, scenario="mixed_storm", seed=42, attack_ratio=0.20
    )
    # Inject an XSS payload into an anomalous row to verify strict html.escape
    xss_payload = '<script>alert(1)</script><img src=x onerror="alert(2)">'
    raw_df.loc[raw_df.index[-1], "status_code"] = 503
    raw_df.loc[raw_df.index[-1], "response_time_ms"] = 4200.0
    raw_df.loc[raw_df.index[-1], "message"] = f"FATAL pool crash {xss_payload}"

    enriched = detect_anomalies(parse_logs(raw_df), z_threshold=3.0, contamination=0.20)

    # 1) JSON report
    json_str = export_json(enriched)
    json_doc = json.loads(json_str)
    assert json_doc["report_version"] == "2.1.0"
    assert json_doc["air_gapped"] is True
    assert json_doc["summary"]["total_records"] == 60
    assert json_doc["summary"]["anomaly_count"] > 0
    assert len(json_doc["mitre_attack_coverage"]) > 0
    assert len(json_doc["top_drain_templates"]) > 0
    assert len(json_doc["remediation_actions"]) > 0

    # 2) Self-contained Air-Gapped HTML report (XSS-escaped & zero external http/https resources)
    html_str = export_html(enriched)
    assert "<!DOCTYPE html>" in html_str
    assert "<script>alert(1)</script>" not in html_str
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_str
    assert "http://" not in html_str
    assert "https://" not in html_str

    # 3) SARIF v2.1.0 report
    sarif_str = export_sarif(enriched)
    sarif_doc = json.loads(sarif_str)
    assert sarif_doc["version"] == "2.1.0"
    assert "$schema" in sarif_doc
    assert "http://" not in sarif_doc["$schema"] and "https://" not in sarif_doc["$schema"]
    assert len(sarif_doc["runs"]) == 1
    run = sarif_doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {"T1110", "T1499.003", "T1499.004", "T1499", "T1190"}.issubset(rule_ids)
    assert len(run["results"]) == json_doc["summary"]["anomaly_count"]
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in {"error", "warning", "note", "none"}
        assert "text" in result["message"]
        assert "mitre_tactic" in result["properties"]


def test_seed_locked_generator_and_evaluator_100_percent_deterministic() -> None:
    df_1, y_1 = generate_logs_with_ground_truth(
        num_records=500, scenario="brute_force_401", seed=42, attack_ratio=0.15
    )
    time.sleep(0.02)
    df_2, y_2 = generate_logs_with_ground_truth(
        num_records=500, scenario="brute_force_401", seed=42, attack_ratio=0.15
    )

    assert y_1 == y_2
    pd.testing.assert_frame_equal(df_1, df_2)

    rep_1 = evaluate_detector(scenario="brute_force_401", num_records=500, seed=42)
    rep_2 = evaluate_detector(scenario="brute_force_401", num_records=500, seed=42)
    assert rep_1["hybrid_logsentry"] == rep_2["hybrid_logsentry"]
    assert rep_1["baseline_zscore"] == rep_2["baseline_zscore"]
