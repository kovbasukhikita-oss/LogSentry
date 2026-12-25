#!/usr/bin/env python3
"""LogSentry — Real-time log tailing & dry-run response CLI agent.

Watches a growing log file incrementally, detects anomalies over a
bounded sliding window, logs dry-run remediation recommendations, and
atomically writes JSON status snapshots for the Streamlit console.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent


def _configure_utf8_streams() -> None:
    """Ensure UTF-8 output on Windows and Linux consoles."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            with contextlib.suppress(OSError, ValueError):
                stream.reconfigure(encoding="utf-8", errors="replace")


def write_atomic_json(target_path: Path, payload: dict[str, Any]) -> None:
    """Atomically write *payload* as UTF-8 JSON via temp file + ``os.replace``."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_fh:
            tmp_name = tmp_fh.name
            json.dump(payload, tmp_fh, indent=2, ensure_ascii=False)
            tmp_fh.write("\n")
            tmp_fh.flush()
            with contextlib.suppress(OSError):
                os.fsync(tmp_fh.fileno())
        os.replace(tmp_name, target_path)
    except OSError:
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                Path(tmp_name).unlink(missing_ok=True)
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate CLI arguments for ``watch_agent``."""
    parser = argparse.ArgumentParser(
        description="LogSentry real-time log tailing & dry-run response agent."
    )
    parser.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Path to the log file to monitor.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=1.0,
        help="Polling interval in seconds when idle (default: 1.0).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=500,
        help="Maximum lines processed per poll iteration (default: 500).",
    )
    parser.add_argument(
        "--window-size",
        type=int,
        default=2000,
        help="Maximum sliding-window baseline events kept in RAM (default: 2000).",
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
        "--from-end",
        action="store_true",
        help="Start tailing from current EOF instead of beginning of file.",
    )
    parser.add_argument(
        "--state-output",
        type=Path,
        default=None,
        help="Optional path for atomic JSON status snapshot.",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=None,
        help="Optional path to append dry-run ResponseAction JSONL records.",
    )
    parser.add_argument(
        "--webhook-url",
        type=str,
        default=None,
        help="Optional HTTP/HTTPS webhook endpoint (inactive unless --enable-webhook is set).",
    )
    parser.add_argument(
        "--enable-webhook",
        action="store_true",
        default=False,
        help="Explicitly enable outbound webhook alerts (disabled by default for Air-Gapped safety).",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        default=False,
        help="Drain all currently available complete lines and exit with code 0.",
    )
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=None,
        help="Optional maximum number of poll iterations before exiting.",
    )

    args = parser.parse_args(argv)
    if args.poll_interval < 0.0:
        parser.error("--poll-interval must be >= 0")
    if args.batch_size < 1:
        parser.error("--batch-size must be >= 1")
    if args.window_size < 1:
        parser.error("--window-size must be >= 1")
    if args.max_iterations is not None and args.max_iterations < 1:
        parser.error("--max-iterations must be >= 1")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Run the watch agent loop and return process exit code."""
    _configure_utf8_streams()
    args = parse_args(argv)

    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from core.responder import ResponseAction, SafeResponder, WebhookNotifier
    from core.stream import FileTailer, StreamAlert, StreamWindowProcessor

    tailer = FileTailer(path=args.file, from_end=args.from_end)
    processor = StreamWindowProcessor(
        window_size=args.window_size,
        z_threshold=args.z_threshold,
        contamination=args.contamination,
    )
    responder = SafeResponder(dry_run=True, audit_log_path=args.audit_log)
    notifier = WebhookNotifier(
        webhook_url=args.webhook_url,
        enabled=bool(args.enable_webhook),
    )

    processed_lines = 0
    total_alerts = 0
    total_actions = 0
    recent_alerts: list[StreamAlert] = []
    recent_actions: list[ResponseAction] = []
    iterations = 0

    def _build_snapshot(status: str) -> dict[str, Any]:
        return {
            "status": status,
            "watched_file": str(args.file),
            "file_offset": tailer.offset,
            "window_buffer_size": processor.buffer_size,
            "processed_lines": processed_lines,
            "total_alerts": total_alerts,
            "total_actions": total_actions,
            "dry_run": True,
            "webhook_enabled": bool(
                notifier.enabled and notifier.webhook_url and notifier.webhook_url.strip()
            ),
            "last_poll_utc": datetime.now(UTC).isoformat(),
            "recent_alerts": [asdict(a) for a in recent_alerts[-25:]],
            "recent_actions": [asdict(a) for a in recent_actions[-25:]],
        }

    try:
        while True:
            iterations += 1
            batch = tailer.read_lines(max_lines=args.batch_size)
            if batch:
                processed_lines += len(batch)
                alerts = processor.process_lines(batch, filename=args.file.name)
                if alerts:
                    total_alerts += len(alerts)
                    recent_alerts = (recent_alerts + alerts)[-25:]
                    actions = responder.plan_actions(alerts)
                    total_actions += len(actions)
                    recent_actions = (recent_actions + actions)[-25:]
                    notifier.notify(
                        {
                            "source": str(args.file),
                            "alerts_count": len(alerts),
                            "alerts": [asdict(a) for a in alerts],
                            "actions": [asdict(act) for act in actions],
                        }
                    )

            if args.once:
                # Drain remaining batches if file exceeds single batch_size
                if batch:
                    continue
                if args.state_output is not None:
                    write_atomic_json(args.state_output, _build_snapshot("completed"))
                break

            if args.state_output is not None:
                write_atomic_json(args.state_output, _build_snapshot("running"))

            if args.max_iterations is not None and iterations >= args.max_iterations:
                if args.state_output is not None:
                    write_atomic_json(args.state_output, _build_snapshot("completed"))
                break

            if not batch:
                time.sleep(args.poll_interval)
    except KeyboardInterrupt:
        if args.state_output is not None:
            write_atomic_json(args.state_output, _build_snapshot("stopped"))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
