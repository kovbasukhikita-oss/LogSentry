"""LogSentry — DuckDB in-memory analytics engine.

Registers a LogSentry DataFrame as the virtual table ``logs`` and
exposes a safe ``execute_query`` method that returns the result,
execution time and any error message.

Includes ``PRESET_QUERIES`` — a dictionary of ready-made SRE analytics
SQL statements.
"""

from __future__ import annotations

import contextlib
import time

import duckdb
import pandas as pd

# ---------------------------------------------------------------------------
# Preset analytical queries
# ---------------------------------------------------------------------------

PRESET_QUERIES: dict[str, str] = {
    "SLA Latency Percentiles by Service": """
SELECT
    service,
    COUNT(*)                                               AS total_events,
    ROUND(QUANTILE_CONT(response_time_ms, 0.50), 2)       AS p50_ms,
    ROUND(QUANTILE_CONT(response_time_ms, 0.90), 2)       AS p90_ms,
    ROUND(QUANTILE_CONT(response_time_ms, 0.95), 2)       AS p95_ms,
    ROUND(QUANTILE_CONT(response_time_ms, 0.99), 2)       AS p99_ms,
    ROUND(MAX(response_time_ms), 2)                        AS max_ms
FROM logs
GROUP BY service
ORDER BY p99_ms DESC;
""",
    "Top Anomalies (score > 60)": """
SELECT
    timestamp,
    service,
    level,
    status_code,
    ROUND(response_time_ms, 1)  AS latency_ms,
    ROUND(z_score, 2)           AS z_score,
    ROUND(anomaly_score, 1)     AS score,
    anomaly_reason,
    LEFT(message, 120)          AS message_preview
FROM logs
WHERE anomaly_score > 60
ORDER BY anomaly_score DESC
LIMIT 50;
""",
    "Per-Minute Error Timeline (401 + 5xx)": """
SELECT
    time_bucket(INTERVAL '1 minute', timestamp)  AS minute,
    COUNT(*) FILTER (WHERE status_code IN (401, 403))  AS auth_failures,
    COUNT(*) FILTER (WHERE status_code >= 500)         AS server_errors,
    COUNT(*)                                           AS total
FROM logs
GROUP BY minute
ORDER BY minute;
""",
    "Heavy Requests (high Z-Score)": """
SELECT
    timestamp,
    service,
    status_code,
    ROUND(response_time_ms, 1)  AS latency_ms,
    ROUND(z_score, 2)           AS z_score,
    LEFT(message, 100)          AS message_preview
FROM logs
WHERE z_score > 2.5
ORDER BY z_score DESC
LIMIT 30;
""",
    "Top Log Templates (Drain)": """
SELECT
    template_id,
    log_template,
    COUNT(*)                              AS hits,
    COUNT(*) FILTER (WHERE is_anomaly)    AS anomalies
FROM logs
GROUP BY template_id, log_template
ORDER BY hits DESC
LIMIT 25;
""",
}


# ---------------------------------------------------------------------------
# LogDatabase
# ---------------------------------------------------------------------------

class LogDatabase:
    """In-memory DuckDB analytics layer for LogSentry DataFrames."""

    def __init__(self) -> None:
        self.con = duckdb.connect(database=":memory:")
        self._registered = False

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, df: pd.DataFrame) -> None:
        """Register *df* as the virtual table ``logs``.

        Re-registering replaces the previous data.
        """
        if self._registered:
            with contextlib.suppress(duckdb.Error):
                self.con.execute("DROP VIEW IF EXISTS logs")
        self.con.register("logs", df)
        self._registered = True

    def load_dataframe(self, df: pd.DataFrame) -> None:
        """Alias for :meth:`register` — load *df* as the ``logs`` table."""
        self.register(df)

    # ------------------------------------------------------------------
    # Query execution
    # ------------------------------------------------------------------

    def execute_query(
        self, sql: str
    ) -> tuple[pd.DataFrame, float, str | None]:
        """Execute *sql* against the registered ``logs`` table.

        Returns
        -------
        tuple[pd.DataFrame, float, str | None]
            ``(result_df, elapsed_ms, error_text)``.  When the query
            succeeds ``error_text`` is ``None``.
        """
        sql = sql.strip()
        if not sql:
            return pd.DataFrame(), 0.0, "Empty query"

        start = time.perf_counter()
        try:
            result = self.con.execute(sql).fetchdf()
            elapsed = (time.perf_counter() - start) * 1000.0
            return result, round(elapsed, 2), None
        except duckdb.Error as exc:
            elapsed = (time.perf_counter() - start) * 1000.0
            return pd.DataFrame(), round(elapsed, 2), str(exc)

    # ------------------------------------------------------------------
    # Convenience
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Explicitly close the DuckDB connection."""
        with contextlib.suppress(duckdb.Error):
            self.con.close()
