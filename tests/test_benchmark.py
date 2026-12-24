"""Unit tests for profiling telemetry in core.evaluator and scripts.benchmark CLI."""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path

import pytest

from core.evaluator import evaluate_detector, format_benchmark_markdown
from scripts.benchmark import main as benchmark_main


def test_evaluate_detector_reproducibility() -> None:
    report_a = evaluate_detector(scenario="mixed_storm", num_records=300, seed=42)
    report_b = evaluate_detector(scenario="mixed_storm", num_records=300, seed=42)
    for key in ("baseline_zscore", "hybrid_logsentry"):
        for metric in ("precision", "recall", "f1_score"):
            assert report_a[key][metric] == report_b[key][metric]


def test_evaluate_detector_telemetry_and_memory() -> None:
    report_no_mem = evaluate_detector(
        scenario="mixed_storm",
        num_records=200,
        seed=42,
        measure_memory=False,
    )
    assert report_no_mem["parse_time_ms"] >= 0
    assert report_no_mem["detect_time_ms"] >= 0
    assert report_no_mem["total_time_ms"] >= 0
    assert report_no_mem["throughput_eps"] > 0
    assert report_no_mem["peak_memory_mb"] is None

    assert not tracemalloc.is_tracing()
    report_with_mem = evaluate_detector(
        scenario="mixed_storm",
        num_records=200,
        seed=42,
        measure_memory=True,
    )
    assert not tracemalloc.is_tracing()
    assert report_with_mem["peak_memory_mb"] is not None
    assert report_with_mem["peak_memory_mb"] > 0


def test_evaluate_detector_preserves_existing_tracemalloc() -> None:
    tracemalloc.start()
    try:
        report = evaluate_detector(
            scenario="mixed_storm",
            num_records=150,
            seed=42,
            measure_memory=True,
        )
        assert tracemalloc.is_tracing()
        assert report["peak_memory_mb"] is not None
        assert report["peak_memory_mb"] > 0
    finally:
        tracemalloc.stop()


def test_format_benchmark_markdown() -> None:
    base_report = {
        "scenario": "mixed_storm",
        "num_records": 200,
        "parse_time_ms": 12.34,
        "detect_time_ms": 45.67,
        "peak_memory_mb": None,
        "baseline_zscore": {"precision": 0.5, "recall": 0.25, "f1_score": 0.3333},
        "hybrid_logsentry": {"precision": 0.95, "recall": 0.9, "f1_score": 0.9243},
    }
    md_na = format_benchmark_markdown([base_report])
    expected_header = (
        "| Scenario | Records | Method | Precision | Recall | F1-Score "
        "| Parse (ms) | Detect (ms) | Peak RAM (MB) |"
    )
    assert expected_header in md_na
    assert "Baseline MAD Z-Score" in md_na
    assert "Hybrid LogSentry" in md_na
    assert "| 12.3 | 45.7 | N/A |" in md_na
    assert "| 0.9500 | 0.9000 | 0.9243 |" in md_na

    mem_report = {**base_report, "peak_memory_mb": 14.256}
    md_mem = format_benchmark_markdown([mem_report])
    assert "| 12.3 | 45.7 | 14.26 |" in md_mem


def test_benchmark_cli_markdown_json_and_output(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    out_file = tmp_path / "bench_report.md"
    rc = benchmark_main(
        [
            "--records",
            "200",
            "--seed",
            "42",
            "--scenarios",
            "mixed_storm",
            "--output",
            str(out_file),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "Baseline MAD Z-Score" in captured.out
    assert "Hybrid LogSentry" in captured.out
    assert out_file.is_file()
    saved_text = out_file.read_text(encoding="utf-8")
    assert "mixed_storm" in saved_text
    assert saved_text.strip() == captured.out.strip()

    rc_json = benchmark_main(
        [
            "--records",
            "200",
            "--seed",
            "42",
            "--scenarios",
            "mixed_storm",
            "--json",
        ]
    )
    assert rc_json == 0
    json_out = capsys.readouterr().out
    payload = json.loads(json_out)
    assert isinstance(payload, list)
    assert len(payload) == 1
    assert payload[0]["scenario"] == "mixed_storm"
    assert payload[0]["num_records"] == 200
    assert payload[0]["peak_memory_mb"] > 0


def test_benchmark_cli_rejects_small_records() -> None:
    with pytest.raises(SystemExit) as exc_info:
        benchmark_main(["--records", "5"])
    assert exc_info.value.code == 2
