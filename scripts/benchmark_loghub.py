#!/usr/bin/env python3
"""Offline CLI benchmark runner for real-world Loghub datasets.

Reads up to ``--limit`` lines from a local Loghub log file, runs LogSentry's
Air-Gapped parsing (with Drain template extraction) and hybrid anomaly
detection pipeline, reports latency/throughput/RAM/MITRE telemetry as a
Markdown table, and optionally exports an OASIS SARIF v2.1.0 report.
"""

from __future__ import annotations

import argparse
import contextlib
import gc
import sys
import time
import tracemalloc
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent

LOGHUB_URL = "https://github.com/logpai/loghub"
DATASET_FILES: dict[str, tuple[str, str]] = {
    "openssh": ("OpenSSH", "OpenSSH/OpenSSH_2k.log (or full SSH.log)"),
    "apache": ("Apache", "Apache/Apache_2k.log (or full Apache.log)"),
    "linux": ("Linux", "Linux/Linux_2k.log (or full Linux.log)"),
    "bgl": ("BGL", "BGL/BGL_2k.log (or full BGL.log)"),
}
VALID_DATASETS: tuple[str, ...] = tuple(DATASET_FILES.keys())
DEFAULT_LIMIT = 50_000


def _configure_utf8_streams() -> None:
    """Ensure UTF-8 output on Windows and Linux consoles."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            with contextlib.suppress(OSError, ValueError):
                stream.reconfigure(encoding="utf-8", errors="replace")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark LogSentry on a local Loghub dataset file (strictly offline)."
        )
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Path to a local Loghub log file (e.g., data/loghub/OpenSSH.log).",
    )
    parser.add_argument(
        "--dataset",
        choices=VALID_DATASETS,
        required=True,
        help="Loghub dataset identifier: openssh, apache, linux, or bgl.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"Maximum number of non-empty lines to read (default: {DEFAULT_LIMIT}).",
    )
    parser.add_argument(
        "--export-sarif",
        type=Path,
        default=None,
        help="Optional output path for an OASIS SARIF v2.1.0 report.",
    )

    args = parser.parse_args(argv)
    if args.limit < 1:
        parser.error("--limit must be >= 1")
    return args


def _print_missing_file_instructions(dataset: str, input_path: Path) -> None:
    """Print clear manual download instructions without raising a traceback."""
    folder, hint = DATASET_FILES[dataset]
    print(
        f"ERROR: Input file not found: {input_path}\n"
        f"\n"
        f"LogSentry runs strictly offline (Air-Gapped) and does not download datasets automatically.\n"
        f"To benchmark the '{dataset}' dataset:\n"
        f"  1. Open {LOGHUB_URL}\n"
        f"  2. Download the {folder} dataset ({hint}).\n"
        f"  3. Place the extracted log file under data/loghub/ (git-ignored), e.g.:\n"
        f"       data/loghub/{folder}.log\n"
        f"  4. Re-run:\n"
        f"       python scripts/benchmark_loghub.py --input data/loghub/{folder}.log "
        f"--dataset {dataset} --limit {DEFAULT_LIMIT}\n",
        file=sys.stderr,
    )


def _read_limited_lines(input_path: Path, limit: int) -> tuple[str, int]:
    """Read up to *limit* non-empty lines from *input_path* in UTF-8."""
    lines: list[str] = []
    with input_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            if not raw_line.strip():
                continue
            lines.append(raw_line)
            if len(lines) >= limit:
                break
    return "".join(lines), len(lines)


def _format_mitre_summary(mitre_counts: dict[str, int]) -> str:
    """Format MITRE ATT&CK counts compactly for the Markdown table."""
    if not mitre_counts:
        return "None"
    ordered = sorted(mitre_counts.items(), key=lambda item: (-item[1], item[0]))
    return ", ".join(f"{mid}: {count}" for mid, count in ordered)


def format_markdown_report(result: dict[str, Any]) -> str:
    """Render benchmark metrics and MITRE distribution as Markdown."""
    mitre_cell = _format_mitre_summary(result["mitre_distribution"])
    lines = [
        "### Loghub Real-World Benchmark",
        "",
        "| Dataset | Rows | Rows/sec | Parse (ms) | Detect (ms) | Peak RAM (MB) | Unique Templates | Anomalies | MITRE ATT&CK Distribution |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
        (
            f"| `{result['dataset']}` "
            f"| {result['rows']:,} "
            f"| {result['rows_per_sec']:,.1f} "
            f"| {result['parse_ms']:.1f} "
            f"| {result['detect_ms']:.1f} "
            f"| {result['peak_ram_mb']:.2f} "
            f"| {result['unique_templates']:,} "
            f"| {result['anomalies']:,} "
            f"| {mitre_cell} |"
        ),
    ]
    return "\n".join(lines)


def run_benchmark(
    input_path: Path,
    dataset: str,
    limit: int = DEFAULT_LIMIT,
    export_sarif_path: Path | None = None,
) -> dict[str, Any]:
    """Run offline parse + detect benchmark on *input_path* and collect telemetry."""
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))

    from core.detector import detect_anomalies
    from core.mitre import MITRE_NONE_PLACEHOLDER
    from core.parser import parse_logs
    from core.reporter import export_sarif

    raw_text, line_count = _read_limited_lines(input_path, limit)

    gc.collect()
    tracemalloc.start()
    try:
        t0 = time.perf_counter()
        parsed_df = parse_logs(raw_text, filename=input_path.name, extract_templates=True)
        parse_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        scored_df = detect_anomalies(parsed_df)
        detect_ms = (time.perf_counter() - t1) * 1000.0

        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    rows = len(scored_df) if len(scored_df) > 0 else line_count
    total_sec = (parse_ms + detect_ms) / 1000.0
    rows_per_sec = rows / total_sec if total_sec > 0.0 else 0.0
    peak_ram_mb = peak_bytes / (1024.0 * 1024.0)

    if "template_id" in scored_df.columns and not scored_df.empty:
        unique_templates = int(scored_df["template_id"].dropna().nunique())
    else:
        unique_templates = 0

    if "is_anomaly" in scored_df.columns and not scored_df.empty:
        anomaly_df = scored_df[scored_df["is_anomaly"].astype(bool)]
    else:
        anomaly_df = scored_df.iloc[0:0]

    anomalies = len(anomaly_df)

    mitre_counter: Counter[str] = Counter()
    if "mitre_id" in anomaly_df.columns and anomalies > 0:
        for raw_mid in anomaly_df["mitre_id"].tolist():
            mid = str(raw_mid).strip()
            if mid and mid != MITRE_NONE_PLACEHOLDER and mid.lower() != "none":
                mitre_counter[mid] += 1

    if export_sarif_path is not None:
        sarif_json = export_sarif(scored_df)
        export_sarif_path.parent.mkdir(parents=True, exist_ok=True)
        export_sarif_path.write_text(sarif_json + "\n", encoding="utf-8")

    return {
        "dataset": dataset,
        "input": str(input_path),
        "rows": rows,
        "rows_per_sec": rows_per_sec,
        "parse_ms": parse_ms,
        "detect_ms": detect_ms,
        "peak_ram_mb": peak_ram_mb,
        "unique_templates": unique_templates,
        "anomalies": anomalies,
        "mitre_distribution": dict(mitre_counter),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Loghub benchmarking."""
    _configure_utf8_streams()
    args = parse_args(argv)

    if not args.input.is_file():
        _print_missing_file_instructions(args.dataset, args.input)
        return 1

    result = run_benchmark(
        input_path=args.input,
        dataset=args.dataset,
        limit=args.limit,
        export_sarif_path=args.export_sarif,
    )
    print(format_markdown_report(result))
    if args.export_sarif is not None:
        print(f"\nSARIF v2.1.0 report saved to: {args.export_sarif}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
