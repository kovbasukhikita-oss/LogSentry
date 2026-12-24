"""Unit tests for core.detector, generator ground truth, and core.evaluator."""

import numpy as np
import pandas as pd

from core.detector import AnomalyDetector, detect_anomalies
from core.evaluator import evaluate_detector
from core.mitre import MITRE_NONE_PLACEHOLDER
from core.parser import CANONICAL_COLUMNS
from generator.log_generator import generate_logs_with_ground_truth


def test_ground_truth_no_leakage() -> None:
    df, y_true = generate_logs_with_ground_truth(
        num_records=300, scenario="mixed_storm", seed=42
    )
    assert list(df.columns) == CANONICAL_COLUMNS
    assert "is_attack" not in df.columns
    assert "_is_attack" not in df.columns
    assert len(y_true) == len(df) == 300
    assert any(y_true) and not all(y_true)


def test_detect_brute_force_401_403() -> None:
    df, _ = generate_logs_with_ground_truth(
        num_records=400, scenario="brute_force_401", seed=42
    )
    enriched = detect_anomalies(df, z_threshold=3.0, contamination=0.20)
    anomalies = enriched[enriched["is_anomaly"]]
    assert not anomalies.empty
    auth_anomalies = anomalies[anomalies["status_code"].isin([401, 403])]
    assert not auth_anomalies.empty
    assert (auth_anomalies["anomaly_reason"] == "Auth / Brute-Force Pattern (401/403)").all()


def test_detect_db_pool_leak_5xx() -> None:
    df, _ = generate_logs_with_ground_truth(
        num_records=400, scenario="db_pool_leak_500", seed=42
    )
    enriched = detect_anomalies(df, z_threshold=3.0, contamination=0.05)
    anomalies = enriched[enriched["is_anomaly"]]
    assert not anomalies.empty
    db_5xx = anomalies[anomalies["status_code"] >= 500]
    assert len(db_5xx) >= 100
    assert db_5xx["anomaly_reason"].isin(
        ["Server Error (HTTP 5xx)", "HTTP 5xx + Latency Spike"]
    ).all()


def test_evaluate_detector_metrics_and_f1() -> None:
    for scen in ("brute_force_401", "db_pool_leak_500", "mixed_storm"):
        report = evaluate_detector(
            scenario=scen,
            num_records=1000,
            seed=42,
            z_threshold=3.0,
            contamination=0.15,
            attack_ratio=0.15,
        )
        assert "baseline_zscore" in report
        assert "hybrid_logsentry" in report
        for key in ("baseline_zscore", "hybrid_logsentry"):
            metrics = report[key]
            assert 0.0 <= metrics["precision"] <= 1.0
            assert 0.0 <= metrics["recall"] <= 1.0
            assert 0.0 <= metrics["f1_score"] <= 1.0

        assert report["hybrid_logsentry"]["f1_score"] > 0.85, (
            f"Expected F1 > 0.85 on {scen}, got {report['hybrid_logsentry']['f1_score']}"
        )

    # Confirm Hybrid beats Baseline on auth-heavy scenarios
    bf_report = evaluate_detector(
        scenario="brute_force_401",
        num_records=1000,
        seed=42,
        z_threshold=3.0,
        contamination=0.15,
        attack_ratio=0.15,
    )
    assert bf_report["hybrid_logsentry"]["f1_score"] > bf_report["baseline_zscore"]["f1_score"]


def test_zero_variance_edge_case() -> None:
    df, _ = generate_logs_with_ground_truth(num_records=50, scenario="normal", seed=7)
    df["response_time_ms"] = 0.0
    enriched = AnomalyDetector().detect(df)
    assert not np.isnan(enriched["z_score"]).any()
    assert not np.isnan(enriched["anomaly_score"]).any()


def test_empty_dataframe_has_all_output_columns() -> None:
    empty_df = pd.DataFrame(columns=CANONICAL_COLUMNS)
    enriched = AnomalyDetector().detect(empty_df)
    expected_output_cols = [
        "z_score",
        "iforest_pred",
        "anomaly_score",
        "is_anomaly",
        "anomaly_reason",
        "mitre_id",
        "mitre_technique",
        "mitre_tactic",
    ]
    for col in expected_output_cols:
        assert col in enriched.columns
    for col in ("mitre_id", "mitre_technique", "mitre_tactic"):
        assert enriched[col].dtype == object


def test_mitre_enrichment_brute_force_401() -> None:
    df, _ = generate_logs_with_ground_truth(
        num_records=400, scenario="brute_force_401", seed=42
    )
    enriched = detect_anomalies(df, z_threshold=3.0, contamination=0.20)
    anomalies = enriched[enriched["is_anomaly"]]
    auth_anomalies = anomalies[anomalies["status_code"].isin([401, 403])]
    assert not auth_anomalies.empty
    assert (auth_anomalies["mitre_id"] == "T1110").all()
    assert (auth_anomalies["mitre_tactic"] == "Credential Access").all()

    normal_rows = enriched[~enriched["is_anomaly"]]
    assert not normal_rows.empty
    for col in ("mitre_id", "mitre_technique", "mitre_tactic"):
        assert (normal_rows[col] == MITRE_NONE_PLACEHOLDER).all()


def test_mitre_enrichment_db_pool_leak_500() -> None:
    df, _ = generate_logs_with_ground_truth(
        num_records=400, scenario="db_pool_leak_500", seed=42
    )
    enriched = detect_anomalies(df, z_threshold=3.0, contamination=0.05)
    anomalies = enriched[enriched["is_anomaly"]]
    db_5xx = anomalies[anomalies["status_code"] >= 500]
    assert not db_5xx.empty
    assert db_5xx["mitre_id"].isin(["T1499.003", "T1499.004"]).all()
    assert (db_5xx["mitre_tactic"] == "Impact").all()


def test_summary_metrics_mitre_technique_counts() -> None:
    detector = AnomalyDetector(z_threshold=3.0, contamination=0.20)
    empty_metrics = detector.get_summary_metrics(pd.DataFrame(columns=CANONICAL_COLUMNS))
    assert empty_metrics["mitre_technique_counts"] == {}

    df, _ = generate_logs_with_ground_truth(
        num_records=400, scenario="brute_force_401", seed=42
    )
    enriched = detector.detect(df)
    metrics = detector.get_summary_metrics(enriched)
    counts = metrics["mitre_technique_counts"]
    assert isinstance(counts, dict)
    assert len(counts) > 0
    assert any(k.startswith("T1110 · ") for k in counts)
    assert all(not k.startswith(MITRE_NONE_PLACEHOLDER) for k in counts)
    assert all(isinstance(v, int) and v > 0 for v in counts.values())
