"""Unit tests for core.stream, core.responder, and scripts.watch_agent (M2-03)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from core.responder import SafeResponder, WebhookNotifier
from core.stream import FileTailer, StreamAlert, StreamWindowProcessor
from scripts.watch_agent import main as watch_agent_main


def test_file_tailer_append_partial_lines_rotation_and_missing(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.log"
    tailer_missing = FileTailer(missing)
    assert tailer_missing.read_lines() == []

    log_file = tmp_path / "app.log"
    log_file.write_bytes(b"line-1\nline-2\npartial-3")

    tailer = FileTailer(log_file)
    assert tailer.read_lines() == ["line-1", "line-2"]
    # Incomplete line without newline remains buffered at byte offset
    assert tailer.read_lines() == []

    # Complete the partial line and append another line with CRLF
    with log_file.open("ab") as fh:
        fh.write(b"-done\r\nline-4\n")
    assert tailer.read_lines() == ["partial-3-done", "line-4"]
    assert tailer.read_lines() == []

    # Simulate log truncation / rotation (new file size < previous offset)
    log_file.write_bytes(b"rotated-1\n")
    assert tailer.read_lines() == ["rotated-1"]


def test_stream_window_processor_no_duplicate_alerts_and_bounded_buffer() -> None:
    processor = StreamWindowProcessor(
        window_size=25,
        z_threshold=3.0,
        contamination=0.15,
    )

    normal_batch = [
        f"2026-10-15 14:00:{i:02d} [INFO] [api-gateway] status=200 latency=20ms GET /api/v1/health"
        for i in range(20)
    ]
    attack_batch = [
        f"2026-10-15 14:01:{i:02d} [WARN] [auth-service] status=401 latency=15ms "
        f"POST /api/v1/auth/login failed for user admin from 185.220.101.42"
        for i in range(6)
    ]
    followup_normal = [
        f"2026-10-15 14:02:{i:02d} [INFO] [api-gateway] status=200 latency=21ms GET /api/v1/products"
        for i in range(15)
    ]

    _ = processor.process_lines(normal_batch, filename="app.log")
    assert processor.buffer_size == 20

    alerts_attack = processor.process_lines(attack_batch, filename="app.log")
    assert len(alerts_attack) > 0
    assert all(a.mitre_id == "T1110" for a in alerts_attack if a.status_code == 401)
    assert processor.buffer_size == 25  # Capped strictly at window_size=25

    # Next benign batch must NOT re-emit previous 401 alerts from the window
    alerts_followup = processor.process_lines(followup_normal, filename="app.log")
    assert all(a.status_code != 401 for a in alerts_followup)
    assert processor.buffer_size == 25


def test_safe_responder_dry_run_audit_permission_and_injection_guard(
    tmp_path: Path,
) -> None:
    with pytest.raises(PermissionError):
        SafeResponder(dry_run=False)

    audit_path = tmp_path / "audit" / "actions.jsonl"
    responder = SafeResponder(dry_run=True, audit_log_path=audit_path)

    alerts = [
        StreamAlert(
            timestamp="2026-10-15T14:01:01+00:00",
            service="auth-service",
            status_code=401,
            response_time_ms=14.0,
            anomaly_score=92.0,
            anomaly_reason="Auth / Brute-Force Pattern (401/403)",
            mitre_id="T1110",
            mitre_technique="Brute Force",
            mitre_tactic="Credential Access",
            template_id="TPL-0001",
            message="POST /login failed for root from 185.220.101.42",
        ),
        # Duplicate attacker IP should be deduplicated
        StreamAlert(
            timestamp="2026-10-15T14:01:02+00:00",
            service="auth-service",
            status_code=401,
            response_time_ms=15.0,
            anomaly_score=93.0,
            anomaly_reason="Auth / Brute-Force Pattern (401/403)",
            mitre_id="T1110",
            mitre_technique="Brute Force",
            mitre_tactic="Credential Access",
            template_id="TPL-0001",
            message="POST /login failed for admin from 185.220.101.42",
        ),
        StreamAlert(
            timestamp="2026-10-15T14:01:03+00:00",
            service="payment-gateway",
            status_code=503,
            response_time_ms=2400.0,
            anomaly_score=98.0,
            anomaly_reason="HTTP 5xx + Latency Spike",
            mitre_id="T1499.003",
            mitre_technique="Application Exhaustion Flood",
            mitre_tactic="Impact",
            template_id="TPL-0002",
            message="HikariPool timeout",
        ),
        # Malicious service name attempting shell injection
        StreamAlert(
            timestamp="2026-10-15T14:01:04+00:00",
            service="user-db; rm -rf /",
            status_code=500,
            response_time_ms=1900.0,
            anomaly_score=95.0,
            anomaly_reason="Server Error (HTTP 5xx)",
            mitre_id="T1499.004",
            mitre_technique="Application or System Exploitation",
            mitre_tactic="Impact",
            template_id="TPL-0003",
            message="DB failure",
        ),
    ]

    actions = responder.plan_actions(alerts)
    assert len(actions) == 3
    assert actions[0].runbook_id == "AUTH-01"
    assert actions[0].target == "185.220.101.42"
    assert "deny 185.220.101.42;" in actions[0].command
    assert actions[0].dry_run is True
    assert actions[0].status == "DRY_RUN_LOGGED"

    assert actions[1].runbook_id == "DB-01"
    assert actions[1].target == "payment-gateway"
    assert actions[1].status == "DRY_RUN_LOGGED"

    # Unsafe service name was rejected without interpolation
    assert actions[2].status == "SKIPPED"
    assert "rm -rf" not in actions[2].command

    assert audit_path.is_file()
    logged_lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(logged_lines) == 3
    parsed_first = json.loads(logged_lines[0])
    assert parsed_first["target"] == "185.220.101.42"


def test_webhook_notifier_airgapped_default_scheme_validation_and_mock_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    def _forbid_urlopen(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("urlopen must never be called when WebhookNotifier is disabled")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_urlopen)

    # Disabled by default -> strict zero network calls
    default_notifier = WebhookNotifier(webhook_url="https://example.invalid/hook")
    assert default_notifier.enabled is False
    res = default_notifier.notify({"alerts": []})
    assert res == {"sent": False, "reason": "disabled"}
    assert called is False

    # Reject file:// scheme when enabled
    with pytest.raises(ValueError):
        WebhookNotifier(webhook_url="file:///etc/passwd", enabled=True)

    # Mock successful HTTPS POST
    class _DummyResp:
        status = 202

        def __enter__(self) -> _DummyResp:
            return self

        def __exit__(self, *exc: Any) -> None:
            return None

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=5.0: _DummyResp())
    live_notifier = WebhookNotifier(
        webhook_url="https://hooks.example.invalid/logsentry",
        enabled=True,
    )
    ok_res = live_notifier.notify({"ping": True})
    assert ok_res["sent"] is True
    assert ok_res["status_code"] == 202

    # Network failure does not crash the agent
    def _fail_urlopen(req: Any, timeout: float = 5.0) -> Any:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", _fail_urlopen)
    err_res = live_notifier.notify({"ping": True})
    assert err_res["sent"] is False
    assert "connection refused" in err_res["reason"]


def test_watch_agent_cli_once_writes_atomic_state_and_audit(tmp_path: Path) -> None:
    log_path = tmp_path / "live.log"
    state_path = tmp_path / "watch_status.json"
    audit_path = tmp_path / "responder_audit.jsonl"

    lines = [
        f"2026-10-15 15:00:{i:02d} [INFO] [api-gateway] status=200 latency=22ms GET /api/v1/catalog"
        for i in range(25)
    ] + [
        f"2026-10-15 15:01:{i:02d} [WARN] [auth-service] status=401 latency=14ms "
        f"POST /api/v1/auth/login failed for user admin from 45.155.205.233"
        for i in range(6)
    ]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rc = watch_agent_main(
        [
            "--file",
            str(log_path),
            "--once",
            "--batch-size",
            "15",
            "--state-output",
            str(state_path),
            "--audit-log",
            str(audit_path),
        ]
    )
    assert rc == 0
    assert state_path.is_file()
    snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    assert snapshot["status"] == "completed"
    assert snapshot["processed_lines"] == 31
    assert snapshot["dry_run"] is True
    assert snapshot["webhook_enabled"] is False
    assert snapshot["total_alerts"] >= 1
    assert snapshot["total_actions"] >= 1
    assert audit_path.is_file()
