"""LogSentry — Incremental file tailing and bounded sliding-window anomaly stream."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from core.detector import AnomalyDetector
from core.parser import CANONICAL_COLUMNS, parse_logs


@dataclass(frozen=True)
class StreamAlert:
    """Immutable anomaly alert emitted by :class:`StreamWindowProcessor`."""

    timestamp: str
    service: str
    status_code: int
    response_time_ms: float
    anomaly_score: float
    anomaly_reason: str
    mitre_id: str
    mitre_technique: str
    mitre_tactic: str
    template_id: str
    message: str


class FileTailer:
    """Cross-platform incremental log file reader with rotation & partial-line handling."""

    def __init__(
        self,
        path: Path | str,
        from_end: bool = False,
        encoding: str = "utf-8",
    ) -> None:
        self.path = Path(path)
        self.encoding = encoding
        self._offset: int = 0

        if from_end:
            try:
                if self.path.is_file():
                    self._offset = self.path.stat().st_size
            except OSError:
                self._offset = 0

    @property
    def offset(self) -> int:
        """Current byte offset of the last consumed newline."""
        return self._offset

    def read_lines(self, max_lines: int = 1000) -> list[str]:
        """Read up to *max_lines* complete newline-terminated lines from :attr:`path`."""
        if max_lines <= 0:
            return []

        try:
            if not self.path.is_file():
                self._offset = 0
                return []

            with self.path.open("rb") as fh:
                fh.seek(0, 2)
                file_size = fh.tell()

                # Handle log rotation or truncation
                if file_size < self._offset:
                    self._offset = 0

                if file_size == self._offset:
                    return []

                fh.seek(self._offset)
                data = fh.read()
        except OSError:
            return []

        lines: list[str] = []
        pos = 0
        while len(lines) < max_lines:
            nl_idx = data.find(b"\n", pos)
            if nl_idx == -1:
                break
            raw_line = data[pos:nl_idx]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            lines.append(raw_line.decode(self.encoding, errors="replace"))
            pos = nl_idx + 1

        # Advance offset strictly past complete lines; incomplete tail stays unread
        self._offset += pos
        return lines


class StreamWindowProcessor:
    """Bounded sliding-window processor emitting alerts strictly for newly arrived lines."""

    _BUFFER_COLUMNS: tuple[str, ...] = (
        *CANONICAL_COLUMNS,
        "template_id",
        "log_template",
    )

    def __init__(
        self,
        window_size: int = 2000,
        z_threshold: float = 3.0,
        contamination: float = 0.15,
    ) -> None:
        if window_size < 1:
            raise ValueError("window_size must be >= 1")

        self.window_size = window_size
        self.z_threshold = z_threshold
        self.contamination = contamination
        self._detector = AnomalyDetector(
            z_threshold=z_threshold,
            contamination=contamination,
        )
        self._window_df: pd.DataFrame | None = None

    @property
    def buffer_size(self) -> int:
        """Current number of baseline events retained in the sliding window."""
        return 0 if self._window_df is None else len(self._window_df)

    def process_lines(
        self,
        lines: Sequence[str],
        filename: str | None = None,
    ) -> list[StreamAlert]:
        """Parse new *lines*, detect anomalies against window context, and return new alerts."""
        non_empty = [ln for ln in lines if ln and ln.strip()]
        if not non_empty:
            return []

        batch_df = parse_logs("\n".join(non_empty), filename=filename)
        if batch_df.empty:
            return []

        if self._window_df is None or self._window_df.empty:
            combined_df = batch_df[list(self._BUFFER_COLUMNS)].copy()
            is_new = np.ones(len(combined_df), dtype=bool)
        else:
            prev_len = len(self._window_df)
            new_len = len(batch_df)
            combined_df = pd.concat(
                [
                    self._window_df[list(self._BUFFER_COLUMNS)],
                    batch_df[list(self._BUFFER_COLUMNS)],
                ],
                ignore_index=True,
            )
            is_new = np.zeros(prev_len + new_len, dtype=bool)
            is_new[prev_len:] = True

            # Maintain monotonic timestamp ordering while tracking which rows are new
            ts_arr = combined_df["timestamp"].to_numpy()
            if len(ts_arr) > 1 and not bool(np.all(ts_arr[:-1] <= ts_arr[1:])):
                order = np.argsort(ts_arr, kind="mergesort")
                combined_df = combined_df.iloc[order].reset_index(drop=True)
                is_new = is_new[order]

        enriched = self._detector.detect(combined_df)

        # Retain bounded O(window_size) canonical + Drain buffer (drop transient ML cols)
        self._window_df = (
            combined_df[list(self._BUFFER_COLUMNS)]
            .iloc[-self.window_size :]
            .reset_index(drop=True)
        )

        new_anom_mask = is_new & enriched["is_anomaly"].to_numpy(dtype=bool)
        if not bool(new_anom_mask.any()):
            return []

        anom_rows = enriched.loc[new_anom_mask]
        alerts: list[StreamAlert] = []
        for row in anom_rows.to_dict(orient="records"):
            ts_val = row["timestamp"]
            ts_str = ts_val.isoformat() if hasattr(ts_val, "isoformat") else str(ts_val)
            alerts.append(
                StreamAlert(
                    timestamp=ts_str,
                    service=str(row["service"]),
                    status_code=int(row["status_code"]),
                    response_time_ms=round(float(row["response_time_ms"]), 2),
                    anomaly_score=round(float(row["anomaly_score"]), 2),
                    anomaly_reason=str(row["anomaly_reason"]),
                    mitre_id=str(row["mitre_id"]),
                    mitre_technique=str(row["mitre_technique"]),
                    mitre_tactic=str(row["mitre_tactic"]),
                    template_id=str(row.get("template_id", "TPL-0000")),
                    message=str(row["message"]),
                )
            )
        return alerts
