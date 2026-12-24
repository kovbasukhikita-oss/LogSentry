#!/usr/bin/env python3
"""Reproducible CLI benchmark for LogSentry.

Runs blind end-to-end evaluation (parse + ML anomaly detection) across
attack scenarios with timing and peak Python memory telemetry.
"""

from __future__ import annotations

import argparse
import contextlib
import gc
import json
import sys
from collections.abc import Sequence
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

VALID_SCENARIOS: frozenset[str] = frozenset(
    {"normal", "brute_force_401", "db_pool_leak_500", "mixed_storm"}
)
DEFAULT_SCENARIOS: tuple[str, ...] = (
    "brute_force_401",
    "db_pool_leak_500",
    "mixed_storm",
)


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
        description="Run reproducible LogSentry ML benchmark with latency and RAM telemetry."
    )
    parser.add_argument(
        "--records",
        type=int,
        default=100_000,
        help="Number of synthetic log records per scenario (default: 100000, min: 10).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for deterministic log generation (default: 42).",
    )
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=list(DEFAULT_SCENARIOS),
        help="One or more attack scenarios to benchmark.",
    )
    parser.add_argument(
        "--z-threshold",
        type=float,
        default=3.0,
        help="Robust MAD Z-Score threshold (default: 3.0).",
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=0.15,
        help="Isolation Forest contamination ratio (default: 0.15).",
    )
    parser.add_argument(
        "--attack-ratio",
        type=float,
        default=0.15,
        help="Injected attack fraction for mixed scenarios (default: 0.15).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to save the Markdown report in UTF-8.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output benchmark reports as JSON instead of Markdown.",
    )

    args = parser.parse_args(argv)

    if args.records < 10:
        parser.error("--records must be >= 10")

    invalid = [name for name in args.scenarios if name not in VALID_SCENARIOS]
    if invalid:
        allowed = ", ".join(sorted(VALID_SCENARIOS))
        bad = ", ".join(invalid)
        parser.error(f"invalid scenario(s): {bad} (allowed: {allowed})")

    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Execute benchmark CLI and return process exit code."""
    _configure_utf8_streams()
    args = parse_args(argv)

    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from core.evaluator import evaluate_detector, format_benchmark_markdown

    reports = []
    for scenario in args.scenarios:
        gc.collect()
        report = evaluate_detector(
            scenario=scenario,
            num_records=args.records,
            seed=args.seed,
            z_threshold=args.z_threshold,
            contamination=args.contamination,
            attack_ratio=args.attack_ratio,
            measure_memory=True,
        )
        reports.append(report)

    markdown = format_benchmark_markdown(reports)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(markdown + "\n", encoding="utf-8")

    if args.as_json:
        print(json.dumps(reports, indent=2, ensure_ascii=False))
    else:
        print(markdown)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
