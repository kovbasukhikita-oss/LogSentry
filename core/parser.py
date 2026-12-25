"""LogSentry — Universal log parser with format auto-detection.

Accepts DataFrames, dicts, UploadedFile objects, bytes, strings, and
IO streams.  Detects CSV/TSV, JSON/NDJSON, and raw text log formats
(Nginx, Apache, Syslog, structured app logs) and normalises every
input into the canonical 6-column LogSentry schema.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

import numpy as np
import pandas as pd

from core.drain import DrainParser

# ---------------------------------------------------------------------------
# Compiled regex patterns for raw text log parsing
# ---------------------------------------------------------------------------

# 1) Nginx / Apache Combined & Common access log
#    127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /a.html HTTP/1.0" 200 2326 "..." "..." 0.042
_RE_NGINX = re.compile(
    r"(?P<ip>\S+)\s+\S+\s+\S+\s+"
    r"\[(?P<datetime>[^\]]+)\]\s+"
    r'"(?P<method>\S+)\s+(?P<uri>\S+)\s+\S+"\s+'
    r"(?P<status>\d{3})\s+\S+"
    r"(?:\s+\"[^\"]*\"\s+\"[^\"]*\")?"
    r"(?:\s+(?P<rt>[\d.]+))?"
)

# 2) Structured app log
#    2026-10-15 14:22:01,115 [ERROR] [payment-gateway] status=502 latency=1420ms ...
_RE_APP = re.compile(
    r"(?P<datetime>\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}[,.\d]*)\s+"
    r"\[?(?P<level>DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\]?\s+"
    r"\[?(?P<service>[A-Za-z0-9_.:-]+)\]?\s+"
    r"(?:status=(?P<status>\d{3}))?\s*"
    r"(?:latency=(?P<latency>[\d.]+)\s*(?P<lat_unit>ms|s|sec|msec))?\s*"
    r"(?P<message>.*)"
)

# 3a) Syslog RFC-3164
#    <PRI>Oct 15 14:22:01 host app[pid]: message
_RE_SYSLOG3164 = re.compile(
    r"(?:<\d+>)?"
    r"(?P<datetime>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<app>\S+?)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)"
)

# 3b) Syslog RFC-5424
#    <PRI>1 2026-10-15T14:22:01.123Z host app - - - message
_RE_SYSLOG5424 = re.compile(
    r"(?:<\d+>)?\d*\s*"
    r"(?P<datetime>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s]*)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+"
    r"(?:\S+\s+){0,3}"
    r"(?P<message>.*)"
)

# 4) Heuristic fallback helpers
_RE_DATETIME = re.compile(
    r"(\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2}[,.\d]*)"
    r"|([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
_RE_LEVEL = re.compile(
    r"\b(ERROR|WARN|WARNING|INFO|DEBUG|CRITICAL|FATAL)\b", re.IGNORECASE
)
_RE_HTTP_CODE = re.compile(r"\b([1-5]\d{2})\b")
_RE_LATENCY = re.compile(
    r"(\d+(?:\.\d+)?)\s*(ms|s|sec|msec)\b", re.IGNORECASE
)

# ---------------------------------------------------------------------------
# Column alias map → canonical name
# ---------------------------------------------------------------------------

_COLUMN_ALIASES: dict[str, str] = {
    "ts": "timestamp",
    "time": "timestamp",
    "date": "timestamp",
    "datetime": "timestamp",
    "@timestamp": "timestamp",
    "event_time": "timestamp",
    "log_time": "timestamp",
    "created_at": "timestamp",
    "svc": "service",
    "host": "service",
    "hostname": "service",
    "source": "service",
    "app": "service",
    "application": "service",
    "server": "service",
    "origin": "service",
    "severity": "level",
    "log_level": "level",
    "loglevel": "level",
    "lvl": "level",
    "priority": "level",
    "status": "status_code",
    "http_status": "status_code",
    "code": "status_code",
    "response_code": "status_code",
    "statuscode": "status_code",
    "http_code": "status_code",
    "latency": "response_time_ms",
    "duration": "response_time_ms",
    "elapsed": "response_time_ms",
    "response_time": "response_time_ms",
    "rt": "response_time_ms",
    "duration_ms": "response_time_ms",
    "latency_ms": "response_time_ms",
    "request_time": "response_time_ms",
    "msg": "message",
    "text": "message",
    "body": "message",
    "log": "message",
    "event": "message",
    "description": "message",
    "detail": "message",
    "details": "message",
    "uri": "message",
    "request": "message",
    "path": "message",
}

CANONICAL_COLUMNS = [
    "timestamp",
    "service",
    "level",
    "status_code",
    "response_time_ms",
    "message",
]


# ---------------------------------------------------------------------------
# LogParser class
# ---------------------------------------------------------------------------

class LogParser:
    """Universal parser that normalises heterogeneous log data into the
    canonical LogSentry 6-column schema."""

    def parse(
        self,
        data: Any,
        filename: str | None = None,
        *,
        extract_templates: bool = True,
    ) -> pd.DataFrame:
        """Parse *data* and return a normalised DataFrame.

        Parameters
        ----------
        data
            ``pd.DataFrame``, ``list[dict]``, Streamlit ``UploadedFile``,
            ``bytes``, ``str``, ``io.BytesIO``, or ``io.StringIO``.
        filename : str | None
            Optional original filename; used to infer format when the
            content itself is ambiguous.
        extract_templates : bool
            When ``True`` (default), enrich the returned DataFrame with
            ``template_id`` and ``log_template`` via :class:`DrainParser`.
        """
        df = self._ingest(data, filename)
        df = self._rename_columns(df)
        df = self._ensure_columns(df)
        df = self._normalise_types(df)
        if extract_templates:
            df = self._attach_templates(df)
        return df

    # ------------------------------------------------------------------
    # Ingestion — convert any input into a raw DataFrame
    # ------------------------------------------------------------------

    def _ingest(self, data: Any, filename: str | None) -> pd.DataFrame:
        # Already a DataFrame
        if isinstance(data, pd.DataFrame):
            return data.copy()

        # List of dicts
        if isinstance(data, list):
            return pd.DataFrame(data)

        # Streamlit UploadedFile (has .getvalue and .name)
        if hasattr(data, "getvalue") and hasattr(data, "name"):
            raw_bytes: bytes = data.getvalue()
            fname: str = filename or getattr(data, "name", "upload.log")
            return self._parse_raw(raw_bytes.decode("utf-8", errors="replace"), fname)

        # bytes
        if isinstance(data, bytes):
            text = data.decode("utf-8", errors="replace")
            return self._parse_raw(text, filename or "data.log")

        # io.BytesIO
        if isinstance(data, io.BytesIO):
            data.seek(0)
            text = data.read().decode("utf-8", errors="replace")
            return self._parse_raw(text, filename or "data.log")

        # io.StringIO
        if isinstance(data, io.StringIO):
            data.seek(0)
            text = data.read()
            return self._parse_raw(text, filename or "data.log")

        # str
        if isinstance(data, str):
            return self._parse_raw(data, filename or "data.log")

        raise TypeError(f"Unsupported data type: {type(data)}")

    # ------------------------------------------------------------------
    # Raw text → DataFrame (format sniffer)
    # ------------------------------------------------------------------

    def _parse_raw(self, text: str, filename: str) -> pd.DataFrame:
        text = text.strip()
        if not text:
            return pd.DataFrame(columns=CANONICAL_COLUMNS)

        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

        # --- Try JSON first ---
        if ext in ("json", "ndjson", "") or text.lstrip().startswith(("{", "[")):
            df = self._try_json(text)
            if df is not None and not df.empty:
                return df

        # --- Try CSV/TSV ---
        if ext in ("csv", "tsv", "") or ("," in text.split("\n", 1)[0]):
            df = self._try_csv(text)
            if df is not None and not df.empty and len(df.columns) >= 2:
                return df

        # --- Raw text log parsing ---
        return self._parse_text_lines(text)

    # ------------------------------------------------------------------
    # JSON / NDJSON
    # ------------------------------------------------------------------

    def _try_json(self, text: str) -> pd.DataFrame | None:
        # Try full JSON parse
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                return pd.DataFrame(obj)
            if isinstance(obj, dict):
                for key in ("logs", "data", "records", "events"):
                    if key in obj and isinstance(obj[key], list):
                        return pd.DataFrame(obj[key])
                return pd.DataFrame([obj])
        except (json.JSONDecodeError, ValueError):
            pass

        # NDJSON (line-by-line)
        records: list[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except (json.JSONDecodeError, ValueError):
                continue
        if records:
            return pd.DataFrame(records)
        return None

    # ------------------------------------------------------------------
    # CSV / TSV
    # ------------------------------------------------------------------

    @staticmethod
    def _try_csv(text: str) -> pd.DataFrame | None:
        try:
            df = pd.read_csv(
                io.StringIO(text),
                sep=None,
                engine="python",
                on_bad_lines="skip",
            )
            return df
        except (ValueError, TypeError, csv.Error):
            # ParserError / EmptyDataError / UnicodeDecodeError subclass ValueError;
            # csv.Error comes from delimiter sniffing (sep=None).
            return None

    # ------------------------------------------------------------------
    # Text log lines — cascading regex
    # ------------------------------------------------------------------

    def _parse_text_lines(self, text: str) -> pd.DataFrame:
        rows: list[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            row = self._match_nginx(line)
            if row is None:
                row = self._match_app(line)
            if row is None:
                row = self._match_syslog3164(line)
            if row is None:
                row = self._match_syslog5424(line)
            if row is None:
                row = self._match_heuristic(line)
            rows.append(row)

        if not rows:
            return pd.DataFrame(columns=CANONICAL_COLUMNS)
        return pd.DataFrame(rows)

    # --- Nginx / Apache ---
    @staticmethod
    def _match_nginx(line: str) -> dict | None:
        m = _RE_NGINX.match(line)
        if not m:
            return None
        rt_raw = m.group("rt")
        rt_ms = 0.0
        if rt_raw:
            rt_val = float(rt_raw)
            rt_ms = rt_val * 1000.0 if rt_val < 10.0 else rt_val
        status = int(m.group("status"))
        level = "ERROR" if status >= 500 else ("WARN" if status >= 400 else "INFO")
        return {
            "timestamp": m.group("datetime"),
            "service": m.group("ip"),
            "level": level,
            "status_code": status,
            "response_time_ms": round(rt_ms, 2),
            "message": f'{m.group("method")} {m.group("uri")}',
        }

    # --- Structured app log ---
    @staticmethod
    def _match_app(line: str) -> dict | None:
        m = _RE_APP.match(line)
        if not m:
            return None
        status = int(m.group("status")) if m.group("status") else 0
        latency = 0.0
        if m.group("latency"):
            latency = float(m.group("latency"))
            unit = (m.group("lat_unit") or "ms").lower()
            if unit in ("s", "sec"):
                latency *= 1000.0
        lvl = (m.group("level") or "INFO").upper()
        if lvl == "WARNING":
            lvl = "WARN"
        if lvl == "FATAL":
            lvl = "CRITICAL"
        if status == 0:
            status = 500 if lvl in ("ERROR", "CRITICAL") else (400 if lvl == "WARN" else 200)
        return {
            "timestamp": m.group("datetime"),
            "service": m.group("service"),
            "level": lvl,
            "status_code": status,
            "response_time_ms": round(latency, 2),
            "message": (m.group("message") or "").strip(),
        }

    # --- Syslog RFC-3164 ---
    @staticmethod
    def _match_syslog3164(line: str) -> dict | None:
        m = _RE_SYSLOG3164.match(line)
        if not m:
            return None
        msg = m.group("message") or ""
        level_m = _RE_LEVEL.search(msg)
        level = level_m.group(1).upper() if level_m else "INFO"
        if level == "WARNING":
            level = "WARN"
        if level == "FATAL":
            level = "CRITICAL"
        code_m = _RE_HTTP_CODE.search(msg)
        status = int(code_m.group(1)) if code_m else (500 if level in ("ERROR", "CRITICAL") else 200)
        lat_m = _RE_LATENCY.search(msg)
        latency = 0.0
        if lat_m:
            latency = float(lat_m.group(1))
            if lat_m.group(2).lower() in ("s", "sec"):
                latency *= 1000.0
        return {
            "timestamp": m.group("datetime"),
            "service": m.group("host"),
            "level": level,
            "status_code": status,
            "response_time_ms": round(latency, 2),
            "message": msg.strip(),
        }

    # --- Syslog RFC-5424 ---
    @staticmethod
    def _match_syslog5424(line: str) -> dict | None:
        m = _RE_SYSLOG5424.match(line)
        if not m:
            return None
        msg = m.group("message") or ""
        level_m = _RE_LEVEL.search(msg)
        level = level_m.group(1).upper() if level_m else "INFO"
        if level == "WARNING":
            level = "WARN"
        if level == "FATAL":
            level = "CRITICAL"
        code_m = _RE_HTTP_CODE.search(msg)
        status = int(code_m.group(1)) if code_m else (500 if level in ("ERROR", "CRITICAL") else 200)
        lat_m = _RE_LATENCY.search(msg)
        latency = 0.0
        if lat_m:
            latency = float(lat_m.group(1))
            if lat_m.group(2).lower() in ("s", "sec"):
                latency *= 1000.0
        return {
            "timestamp": m.group("datetime"),
            "service": m.group("host"),
            "level": level,
            "status_code": status,
            "response_time_ms": round(latency, 2),
            "message": msg.strip(),
        }

    # --- Heuristic fallback ---
    @staticmethod
    def _match_heuristic(line: str) -> dict:
        ts_m = _RE_DATETIME.search(line)
        ts_str = (ts_m.group(1) or ts_m.group(2)) if ts_m else ""
        level_m = _RE_LEVEL.search(line)
        level = level_m.group(1).upper() if level_m else "INFO"
        if level == "WARNING":
            level = "WARN"
        if level == "FATAL":
            level = "CRITICAL"
        code_m = _RE_HTTP_CODE.search(line)
        status = int(code_m.group(1)) if code_m else (500 if level in ("ERROR", "CRITICAL") else 200)
        lat_m = _RE_LATENCY.search(line)
        latency = 0.0
        if lat_m:
            latency = float(lat_m.group(1))
            if lat_m.group(2).lower() in ("s", "sec"):
                latency *= 1000.0
        return {
            "timestamp": ts_str,
            "service": "unknown",
            "level": level,
            "status_code": status,
            "response_time_ms": round(latency, 2),
            "message": line,
        }

    # ------------------------------------------------------------------
    # Column normalisation
    # ------------------------------------------------------------------

    @staticmethod
    def _rename_columns(df: pd.DataFrame) -> pd.DataFrame:
        rename_map: dict[str, str] = {}
        lower_cols = {c.lower().strip(): c for c in df.columns}
        for alias, canon in _COLUMN_ALIASES.items():
            if alias in lower_cols and canon not in df.columns:
                rename_map[lower_cols[alias]] = canon
        if rename_map:
            df = df.rename(columns=rename_map)
        return df

    @staticmethod
    def _ensure_columns(df: pd.DataFrame) -> pd.DataFrame:
        if "timestamp" not in df.columns:
            df["timestamp"] = pd.Timestamp.now(tz="UTC")
        if "service" not in df.columns:
            df["service"] = "unknown"
        if "message" not in df.columns:
            df["message"] = ""

        has_level = "level" in df.columns
        has_status = "status_code" in df.columns

        if not has_level and has_status:
            df["status_code"] = pd.to_numeric(df["status_code"], errors="coerce").fillna(200).astype("int64")
            df["level"] = np.where(
                df["status_code"] >= 500,
                "ERROR",
                np.where(df["status_code"] >= 400, "WARN", "INFO"),
            )
        elif has_level and not has_status:
            df["level"] = df["level"].astype(str).str.upper()
            df["status_code"] = np.where(
                df["level"].isin(["ERROR", "CRITICAL"]),
                500,
                np.where(df["level"] == "WARN", 400, 200),
            )
        elif not has_level and not has_status:
            df["level"] = "INFO"
            df["status_code"] = 200

        if "response_time_ms" not in df.columns:
            df["response_time_ms"] = 0.0

        return df

    @staticmethod
    def empty_dataframe() -> pd.DataFrame:
        """Return an empty DataFrame with the canonical LogSentry schema."""
        return pd.DataFrame(
            {
                "timestamp": pd.Series([], dtype="datetime64[us, UTC]"),
                "service": pd.Series([], dtype="object"),
                "level": pd.Series([], dtype="object"),
                "status_code": pd.Series([], dtype="int64"),
                "response_time_ms": pd.Series([], dtype="float64"),
                "message": pd.Series([], dtype="object"),
            }
        )

    @staticmethod
    def _normalise_types(df: pd.DataFrame) -> pd.DataFrame:
        # Timestamp — force microsecond resolution to avoid Pandas 3.x unit mismatch
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
        df["timestamp"] = df["timestamp"].dt.as_unit("us")
        nat_mask = df["timestamp"].isna()
        if nat_mask.any():
            now_us = pd.Timestamp.now(tz="UTC").as_unit("us")
            df["timestamp"] = df["timestamp"].fillna(now_us)
        df = df.sort_values("timestamp").reset_index(drop=True)

        # String columns
        df["service"] = df["service"].astype(str).str.strip()
        df["level"] = df["level"].astype(str).str.upper().str.strip()
        df["level"] = df["level"].replace({"WARNING": "WARN", "FATAL": "CRITICAL"})
        df["message"] = df["message"].astype(str)

        # Numeric columns
        df["status_code"] = pd.to_numeric(df["status_code"], errors="coerce").fillna(200).astype("int64")
        df["response_time_ms"] = pd.to_numeric(df["response_time_ms"], errors="coerce").fillna(0.0).astype("float64")
        df["response_time_ms"] = df["response_time_ms"].replace([np.inf, -np.inf], 0.0)

        # Keep only canonical columns (plus any extra the user may want)
        return df

    @staticmethod
    def _attach_templates(df: pd.DataFrame) -> pd.DataFrame:
        """Attach ``template_id`` and ``log_template`` object columns using Drain."""
        if df.empty:
            df["template_id"] = pd.Series([], dtype="object")
            df["log_template"] = pd.Series([], dtype="object")
            return df

        codes, uniques = pd.factorize(df["message"], sort=False)
        unique_messages = [u if isinstance(u, str) else str(u) for u in uniques]
        unique_ids, unique_patterns = DrainParser().extract_templates(unique_messages)

        id_lut = np.array(unique_ids, dtype=object)
        pat_lut = np.array(unique_patterns, dtype=object)
        df["template_id"] = pd.Series(id_lut[codes], index=df.index, dtype=object)
        df["log_template"] = pd.Series(pat_lut[codes], index=df.index, dtype=object)
        return df


# -----------------------------------------------------------------------
# Module-level convenience functions
# -----------------------------------------------------------------------

_parser = LogParser()


def parse_logs(
    data: Any,
    filename: str | None = None,
    *,
    extract_templates: bool = True,
) -> pd.DataFrame:
    """Parse *data* into a normalised LogSentry DataFrame."""
    return _parser.parse(data, filename, extract_templates=extract_templates)


# Alias
normalize_logs = parse_logs
