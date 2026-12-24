"""LogSentry — Blind ML evaluation and benchmarking suite.

Evaluates anomaly detection quality (Precision, Recall, F1-score) without
any data leakage: ground-truth ``is_attack`` labels are kept strictly
outside the parser and detector inputs.
"""

from __future__ import annotations

import time
import tracemalloc
from collections.abc import Sequence
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from core.detector import AnomalyDetector
from core.parser import CANONICAL_COLUMNS, parse_logs
from generator.log_generator import generate_logs_with_ground_truth


def _compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    """Compute Precision, Recall, F1-score and confusion matrix counts."""
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[False, True]).ravel()

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "predicted_positives": int(y_pred.sum()),
    }


def evaluate_detector(
    df: pd.DataFrame | None = None,
    y_true: Sequence[bool] | None = None,
    *,
    scenario: str = "mixed_storm",
    num_records: int = 1000,
    seed: int | None = 42,
    z_threshold: float = 3.0,
    contamination: float = 0.15,
    attack_ratio: float = 0.15,
    measure_memory: bool = False,
) -> dict[str, Any]:
    """Run a blind benchmark comparing Baseline Z-Score vs Hybrid LogSentry.

    Ground-truth labels are stripped before entering ``parse_logs`` and
    ``AnomalyDetector`` to guarantee zero data leakage.

    Parameters
    ----------
    df : pd.DataFrame | None
        Optional pre-generated DataFrame. When omitted, logs are generated
        for *scenario*.
    y_true : Sequence[bool] | None
        Ground-truth attack flags aligned with *df*.
    scenario : str
        Scenario name when generating logs automatically.
    num_records : int
        Number of log records to generate when *df* is omitted.
    seed : int | None
        Random seed for reproducibility.
    z_threshold : float
        Threshold used for the Robust MAD Z-Score baseline and detector.
    contamination : float
        Contamination parameter for ``IsolationForest``.
    attack_ratio : float
        Fraction of injected attack events when generating mixed scenarios.
    measure_memory : bool
        When ``True``, measure peak Python memory allocation in MiB using
        ``tracemalloc`` around parsing and detection.

    Returns
    -------
    dict[str, Any]
        Metrics dictionary containing ``baseline_zscore`` and
        ``hybrid_logsentry`` sub-dicts with Precision, Recall, F1-score,
        confusion matrix counts, timing telemetry, and optional peak memory.
    """
    if df is None or y_true is None:
        df, y_true = generate_logs_with_ground_truth(
            num_records=num_records,
            scenario=scenario,
            seed=seed,
            attack_ratio=attack_ratio,
        )

    y_true_arr = np.asarray(list(y_true), dtype=bool)
    if len(y_true_arr) != len(df):
        raise ValueError(
            f"Length mismatch between DataFrame ({len(df)}) and y_true ({len(y_true_arr)})."
        )

    # Strict anti-leakage barrier: pass ONLY the 6 canonical columns with fresh attrs
    blind_payload = {col: df[col].copy() for col in CANONICAL_COLUMNS}
    blind_df = pd.DataFrame(blind_payload)

    peak_memory_mb: float | None = None
    started_tracemalloc = False
    if measure_memory:
        if tracemalloc.is_tracing():
            tracemalloc.reset_peak()
        else:
            tracemalloc.start()
            started_tracemalloc = True

    try:
        t_parse_start = time.perf_counter()
        parsed_df = parse_logs(blind_df)
        t_parse_end = time.perf_counter()

        detector = AnomalyDetector(z_threshold=z_threshold, contamination=contamination)
        t_detect_start = time.perf_counter()
        enriched_df = detector.detect(parsed_df)
        t_detect_end = time.perf_counter()

        if measure_memory:
            _, peak_bytes = tracemalloc.get_traced_memory()
            peak_memory_mb = round(peak_bytes / (1024 * 1024), 2)
    finally:
        if started_tracemalloc:
            tracemalloc.stop()

    parse_sec = max(t_parse_end - t_parse_start, 0.0)
    detect_sec = max(t_detect_end - t_detect_start, 0.0)
    total_sec = parse_sec + detect_sec
    n_records = len(enriched_df)
    parse_time_ms = round(parse_sec * 1000.0, 2)
    detect_time_ms = round(detect_sec * 1000.0, 2)
    total_time_ms = round(total_sec * 1000.0, 2)
    throughput_eps = round(n_records / total_sec, 1) if total_sec > 0.0 else 0.0

    y_pred_baseline = (enriched_df["z_score"].to_numpy(dtype="float64") >= z_threshold)
    y_pred_hybrid = enriched_df["is_anomaly"].to_numpy(dtype=bool)

    baseline_metrics = _compute_binary_metrics(y_true_arr, y_pred_baseline)
    hybrid_metrics = _compute_binary_metrics(y_true_arr, y_pred_hybrid)

    return {
        "scenario": scenario,
        "num_records": n_records,
        "actual_positives": int(y_true_arr.sum()),
        "attack_ratio": attack_ratio,
        "z_threshold": z_threshold,
        "contamination": contamination,
        "baseline_zscore": baseline_metrics,
        "hybrid_logsentry": hybrid_metrics,
        "f1_delta": round(hybrid_metrics["f1_score"] - baseline_metrics["f1_score"], 4),
        "parse_time_ms": parse_time_ms,
        "detect_time_ms": detect_time_ms,
        "total_time_ms": total_time_ms,
        "throughput_eps": throughput_eps,
        "peak_memory_mb": peak_memory_mb,
    }


def run_benchmark(
    scenarios: Sequence[str] | None = None,
    num_records: int = 1000,
    seed: int = 42,
    z_threshold: float = 3.0,
    contamination: float = 0.15,
    attack_ratio: float = 0.15,
) -> list[dict[str, Any]]:
    """Run ``evaluate_detector`` across multiple attack scenarios."""
    target_scenarios = list(
        scenarios or ("brute_force_401", "db_pool_leak_500", "mixed_storm")
    )
    return [
        evaluate_detector(
            scenario=scen,
            num_records=num_records,
            seed=seed,
            z_threshold=z_threshold,
            contamination=contamination,
            attack_ratio=attack_ratio,
        )
        for scen in target_scenarios
    ]


def format_benchmark_markdown(reports: Sequence[dict[str, Any]]) -> str:
    """Format benchmark reports as a README-ready Markdown table."""
    lines = [
        "| Scenario | Records | Method | Precision | Recall | F1-Score | Parse (ms) | Detect (ms) | Peak RAM (MB) |",
        "|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for report in reports:
        scenario = str(report["scenario"])
        records = f"{int(report['num_records']):,}"
        parse_ms = f"{float(report.get('parse_time_ms', 0.0)):.1f}"
        detect_ms = f"{float(report.get('detect_time_ms', 0.0)):.1f}"
        peak_mem = report.get("peak_memory_mb")
        peak_str = f"{float(peak_mem):.2f}" if peak_mem is not None else "N/A"

        for method_key, method_label in (
            ("baseline_zscore", "Baseline MAD Z-Score"),
            ("hybrid_logsentry", "Hybrid LogSentry"),
        ):
            metrics = report[method_key]
            lines.append(
                f"| `{scenario}` | {records} | {method_label} "
                f"| {float(metrics['precision']):.4f} "
                f"| {float(metrics['recall']):.4f} "
                f"| {float(metrics['f1_score']):.4f} "
                f"| {parse_ms} | {detect_ms} | {peak_str} |"
            )

    return "\n".join(lines)
