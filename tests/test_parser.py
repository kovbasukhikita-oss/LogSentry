"""Unit tests for core.parser (Format Sniffer & Schema Lock normalization)."""

import json

import pandas as pd

from core.parser import CANONICAL_COLUMNS, LogParser, parse_logs


def _assert_canonical_schema(df: pd.DataFrame) -> None:
    """Verify the 6 canonical columns and strict dtypes."""
    for col in CANONICAL_COLUMNS:
        assert col in df.columns, f"Missing canonical column: {col}"
    assert df["timestamp"].dtype.tz is not None
    assert df["status_code"].dtype == "int64"
    assert df["response_time_ms"].dtype == "float64"
    assert df["timestamp"].is_monotonic_increasing
    assert not df["timestamp"].isna().any()
    assert not df["response_time_ms"].isna().any()


def test_parse_nginx_access_log() -> None:
    nginx_logs = (
        '192.168.1.10 - frank [10/Oct/2026:13:55:36 +0000] "GET /api/v1/catalog HTTP/1.1" 200 2326 "-" "Mozilla/5.0" 0.042\n'
        '185.220.101.42 - - [10/Oct/2026:13:56:01 +0000] "POST /api/v1/auth/login HTTP/1.1" 401 180 "-" "curl/8.0" 0.015\n'
        '10.0.0.5 - - [10/Oct/2026:13:56:15 +0000] "POST /api/v1/payments/charge HTTP/1.1" 502 512 "-" "okhttp/4.9" 2.450'
    )
    df = parse_logs(nginx_logs, filename="access.log")
    _assert_canonical_schema(df)
    assert len(df) == 3
    assert df["status_code"].tolist() == [200, 401, 502]
    assert df["level"].tolist() == ["INFO", "WARN", "ERROR"]
    assert df["response_time_ms"].iloc[0] == 42.0
    assert df["response_time_ms"].iloc[2] == 2450.0


def test_parse_syslog_rfc3164_and_rfc5424() -> None:
    syslog_lines = (
        "<134>Oct 15 14:22:01 web-01 auth-service[412]: POST /login 401 failed from 185.220.101.42\n"
        "<131>1 2026-10-15T14:22:05Z db-01 postgres 991 - - FATAL: remaining connection slots reserved"
    )
    df = parse_logs(syslog_lines, filename="syslog.log")
    _assert_canonical_schema(df)
    assert len(df) == 2
    assert set(df["service"].tolist()) == {"web-01", "db-01"}
    assert 401 in df["status_code"].tolist()
    assert "CRITICAL" in df["level"].tolist()


def test_parse_json_and_ndjson() -> None:
    payload = [
        {
            "ts": "2026-10-15T10:00:00Z",
            "svc": "api-gateway",
            "severity": "INFO",
            "http_status": 200,
            "latency": 24.5,
            "msg": "GET /health",
        },
        {
            "ts": "2026-10-15T10:00:05Z",
            "svc": "user-db",
            "severity": "CRITICAL",
            "http_status": 503,
            "latency": 3100.0,
            "msg": "Pool exhausted",
        },
    ]
    df_json = parse_logs(json.dumps({"logs": payload}), filename="events.json")
    _assert_canonical_schema(df_json)
    assert len(df_json) == 2
    assert df_json["service"].tolist() == ["api-gateway", "user-db"]
    assert df_json["status_code"].tolist() == [200, 503]

    ndjson_text = "\n".join(json.dumps(item) for item in payload)
    df_ndjson = parse_logs(ndjson_text, filename="events.ndjson")
    _assert_canonical_schema(df_ndjson)
    assert len(df_ndjson) == 2


def test_empty_dataframe_schema() -> None:
    empty = LogParser.empty_dataframe()
    _assert_canonical_schema(empty)
    assert empty.empty
    assert list(empty.columns) == CANONICAL_COLUMNS

    parsed_empty = parse_logs("")
    _assert_canonical_schema(parsed_empty)
    assert parsed_empty.empty
    assert "template_id" in parsed_empty.columns
    assert "log_template" in parsed_empty.columns
    assert parsed_empty["template_id"].dtype == object
    assert parsed_empty["log_template"].dtype == object


def test_parse_unstructured_freeform_logs_extracts_drain_templates() -> None:
    raw_unstructured = (
        "2026-10-15 14:22:01 Worker failed connecting to upstream 10.0.2.15:5432 retry=1 after 1200ms\n"
        "2026-10-15 14:22:03 Worker failed connecting to upstream 10.0.2.99:5432 retry=2 after 1450ms\n"
        "2026-10-15 14:22:05 Cache warmup completed for shard_id=7 in 18ms\n"
    )
    df = parse_logs(raw_unstructured, filename="custom_daemon.txt")
    _assert_canonical_schema(df)
    assert len(df) == 3
    assert "template_id" in df.columns
    assert "log_template" in df.columns
    assert df["template_id"].dtype == object
    assert df["log_template"].dtype == object

    # First two unstructured lines collapse into the same Drain template
    assert df["template_id"].iloc[0] == df["template_id"].iloc[1]
    assert df["log_template"].iloc[0] == df["log_template"].iloc[1]
    assert "<IP>" in df["log_template"].iloc[0]
    assert df["template_id"].iloc[2] != df["template_id"].iloc[0]

    # Opt-out flag omits Drain columns while keeping canonical 6 columns
    df_no_tpl = parse_logs(
        raw_unstructured, filename="custom_daemon.txt", extract_templates=False
    )
    _assert_canonical_schema(df_no_tpl)
    assert list(df_no_tpl.columns) == CANONICAL_COLUMNS
