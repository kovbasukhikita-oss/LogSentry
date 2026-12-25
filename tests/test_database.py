"""Unit tests for core.database (In-Memory DuckDB SQL workbench)."""

from core.database import PRESET_QUERIES, LogDatabase
from core.detector import detect_anomalies
from core.parser import parse_logs
from generator.log_generator import generate_logs


def test_duckdb_register_and_custom_sql() -> None:
    df = detect_anomalies(generate_logs(num_records=200, scenario="mixed_storm", seed=42))
    db = LogDatabase()
    db.register(df)

    res_df, elapsed_ms, err = db.execute_query(
        "SELECT service, COUNT(*) AS cnt FROM logs GROUP BY service ORDER BY cnt DESC;"
    )
    assert err is None
    assert elapsed_ms >= 0.0
    assert not res_df.empty
    assert int(res_df["cnt"].sum()) == 200
    db.close()


def test_duckdb_preset_queries() -> None:
    df = detect_anomalies(
        parse_logs(generate_logs(num_records=300, scenario="mixed_storm", seed=42))
    )
    db = LogDatabase()
    db.load_dataframe(df)

    assert len(PRESET_QUERIES) == 5
    assert "Top Log Templates (Drain)" in PRESET_QUERIES

    for name, sql in PRESET_QUERIES.items():
        res_df, _, err = db.execute_query(sql)
        assert err is None, f"Preset query '{name}' failed: {err}"
        assert res_df is not None

    drain_df, _, drain_err = db.execute_query(
        PRESET_QUERIES["Top Log Templates (Drain)"]
    )
    assert drain_err is None
    assert not drain_df.empty
    assert list(drain_df.columns) == [
        "template_id",
        "log_template",
        "hits",
        "anomalies",
    ]
    assert int(drain_df["hits"].sum()) == 300
    assert drain_df["hits"].is_monotonic_decreasing
    db.close()


def test_duckdb_invalid_sql_returns_error() -> None:
    df = detect_anomalies(generate_logs(num_records=50, scenario="normal", seed=1))
    db = LogDatabase()
    db.register(df)

    res_df, _, err = db.execute_query("SELECT * FROM non_existent_table;")
    assert err is not None
    assert res_df.empty
    db.close()
