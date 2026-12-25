"""End-to-end integration test for LogSentry v2.0 (zero core mocks)."""

from __future__ import annotations

from pathlib import Path

from core.database import PRESET_QUERIES, LogDatabase
from core.detector import AnomalyDetector
from core.parser import CANONICAL_COLUMNS, parse_logs
from core.responder import SafeResponder, WebhookNotifier
from core.stream import FileTailer, StreamWindowProcessor


def _build_mixed_heterogeneous_raw_logs() -> list[str]:
    """Build realistic mixed Nginx + structured app + freeform logs with brute-force & 5xx."""
    lines: list[str] = []

    # 30 normal structured & Nginx events establishing service baselines
    for i in range(15):
        lines.append(
            f"2026-10-15 12:00:{i:02d} [INFO] [api-gateway] status=200 latency={22 + (i % 5)}ms "
            f"GET /api/v1/products?page={i + 1}"
        )
        lines.append(
            f'10.0.0.{10 + i} - - [15/Oct/2026:12:00:{i:02d} +0000] '
            f'"GET /api/v1/catalog HTTP/1.1" 200 1420 "-" "Mozilla/5.0" 0.025'
        )
        lines.append(
            f"2026-10-15 12:00:{i:02d} [INFO] [payment-gateway] status=200 latency={110 + (i % 7)}ms "
            f"GET /api/v1/payments/status/txn_{1000 + i:04x}"
        )

    # Brute-force 401 cluster (T1110)
    for i in range(8):
        lines.append(
            f"2026-10-15 12:02:{i:02d} [WARN] [auth-service] status=401 latency=14ms "
            f"POST /api/v1/auth/login failed for user admin_{i} from 185.220.101.42"
        )

    # DB pool exhaustion 5xx + latency spike cluster (T1499.003 / T1499.004) + freeform
    for i in range(5):
        lines.append(
            f"2026-10-15 12:03:{i:02d} [CRITICAL] [payment-gateway] status=503 latency={2600 + i * 100}ms "
            f"HikariPool-1 - Connection is not available, request timed out after 3000ms"
        )
    lines.append(
        "2026-10-15 12:03:15 ERROR upstream pool exhausted code 502 after 1950ms on node db-replica-2"
    )

    return lines


def test_end_to_end_v2_pipeline_without_mocks(tmp_path: Path) -> None:
    raw_lines = _build_mixed_heterogeneous_raw_logs()
    raw_text = "\n".join(raw_lines) + "\n"

    # 1) Universal parser + Drain template mining
    parsed_df = parse_logs(raw_text, filename="mixed_production.log")
    assert len(parsed_df) == len(raw_lines)
    for col in (*CANONICAL_COLUMNS, "template_id", "log_template"):
        assert col in parsed_df.columns
    assert parsed_df["template_id"].str.startswith("TPL-").all()
    # Dynamic query params & hex txn IDs collapsed into far fewer templates than raw lines
    assert parsed_df["template_id"].nunique() < 12

    # 2) Optimized ML AnomalyDetector + MITRE ATT&CK enrichment
    detector = AnomalyDetector(z_threshold=3.0, contamination=0.15)
    enriched_df = detector.detect(parsed_df)
    assert len(enriched_df) == len(raw_lines)
    assert int(enriched_df["is_anomaly"].sum()) >= 10
    detected_mitre_ids = set(enriched_df.loc[enriched_df["is_anomaly"], "mitre_id"].tolist())
    assert "T1110" in detected_mitre_ids
    assert bool(detected_mitre_ids & {"T1499", "T1499.003", "T1499.004"})

    summary = detector.get_summary_metrics(enriched_df)
    assert summary["total_records"] == len(raw_lines)
    assert summary["anomaly_count"] >= 10
    assert len(summary["mitre_technique_counts"]) >= 2

    # 3) DuckDB In-Memory SQL Workbench (all 5 PRESET_QUERIES including Drain preset)
    db = LogDatabase()
    db.register(enriched_df)
    assert len(PRESET_QUERIES) == 5
    for preset_name, sql in PRESET_QUERIES.items():
        res_df, elapsed_ms, err = db.execute_query(sql)
        assert err is None, f"Preset {preset_name!r} failed: {err}"
        assert elapsed_ms >= 0.0
        assert not res_df.empty, f"Preset {preset_name!r} returned empty result"
    drain_res, _, _ = db.execute_query(PRESET_QUERIES["Top Log Templates (Drain)"])
    assert int(drain_res["hits"].sum()) == len(raw_lines)
    db.close()

    # 4) Streaming FileTailer + StreamWindowProcessor + SafeResponder + Air-Gapped WebhookNotifier
    live_log = tmp_path / "stream_e2e.log"
    audit_jsonl = tmp_path / "audit_e2e.jsonl"

    # Write initial baseline half, then append attack half incrementally
    split_idx = 45
    live_log.write_text("\n".join(raw_lines[:split_idx]) + "\n", encoding="utf-8")

    tailer = FileTailer(live_log)
    stream_proc = StreamWindowProcessor(window_size=100, z_threshold=3.0, contamination=0.15)
    responder = SafeResponder(dry_run=True, audit_log_path=audit_jsonl)
    notifier = WebhookNotifier(webhook_url="https://hooks.example.invalid/soc", enabled=False)

    batch_1 = tailer.read_lines(max_lines=500)
    assert len(batch_1) == split_idx
    _ = stream_proc.process_lines(batch_1, filename=live_log.name)

    with live_log.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(raw_lines[split_idx:]) + "\n")

    batch_2 = tailer.read_lines(max_lines=500)
    assert len(batch_2) == len(raw_lines) - split_idx
    alerts = stream_proc.process_lines(batch_2, filename=live_log.name)
    assert len(alerts) >= 8
    assert any(a.mitre_id == "T1110" for a in alerts)
    assert any(a.mitre_id in {"T1499", "T1499.003", "T1499.004"} for a in alerts)

    actions = responder.plan_actions(alerts)
    assert len(actions) >= 2
    assert all(act.dry_run is True for act in actions)
    assert any(act.runbook_id == "AUTH-01" and "185.220.101.42" in act.command for act in actions)
    assert any(act.runbook_id == "DB-01" for act in actions)
    assert audit_jsonl.is_file()

    webhook_res = notifier.notify({"alerts": len(alerts)})
    assert webhook_res == {"sent": False, "reason": "disabled"}
