"""LogSentry — ML anomaly detection engine.

Two-level pipeline:
1.  **Grouped Hybrid Z-Score** — robust (median / MAD) per-service
    deviation of ``response_time_ms``, with classical fallback.
2.  **Multivariate Isolation Forest** — 11-feature matrix capturing
    latency spikes, error bursts, explicit 401/403 auth-burst counts
    and rates, and message length anomalies.

Output columns appended to the DataFrame:
    ``z_score``, ``iforest_pred``, ``anomaly_score``, ``is_anomaly``,
    ``anomaly_reason``, ``mitre_id``, ``mitre_technique``, ``mitre_tactic``.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from core.mitre import MITRE_NONE_PLACEHOLDER, get_mitre_mapping

# ---------------------------------------------------------------------------
# Level → numeric weight
# ---------------------------------------------------------------------------

_LEVEL_WEIGHT: dict[str, int] = {
    "DEBUG": 0,
    "INFO": 1,
    "WARN": 2,
    "ERROR": 3,
    "CRITICAL": 4,
}


# ---------------------------------------------------------------------------
# AnomalyDetector
# ---------------------------------------------------------------------------

class AnomalyDetector:
    """Stateless detector that enriches a LogSentry DataFrame with
    anomaly metadata."""

    def __init__(
        self,
        z_threshold: float = 3.0,
        contamination: float = 0.05,
    ) -> None:
        self.z_threshold = z_threshold
        self.contamination = contamination

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect(self, df: pd.DataFrame) -> pd.DataFrame:
        """Run the full detection pipeline and return an enriched copy."""
        df = df.copy()

        # Edge-case guards
        if df.empty:
            for col in (
                "z_score",
                "iforest_pred",
                "anomaly_score",
                "is_anomaly",
                "anomaly_reason",
                "mitre_id",
                "mitre_technique",
                "mitre_tactic",
            ):
                if col == "is_anomaly":
                    df[col] = pd.Series(dtype="bool")
                elif col == "iforest_pred":
                    df[col] = pd.Series(dtype="int64")
                elif col in (
                    "anomaly_reason",
                    "mitre_id",
                    "mitre_technique",
                    "mitre_tactic",
                ):
                    df[col] = pd.Series(dtype="object")
                else:
                    df[col] = pd.Series(dtype="float64")
            return df

        # Level 1 — grouped robust Z-score
        df = self._compute_z_scores(df)

        # Level 2 — Isolation Forest
        df = self._isolation_forest(df)

        # Composite flag & reason
        df = self._classify(df)

        return df

    # ------------------------------------------------------------------
    # Level 1 — Grouped robust Z-score
    # ------------------------------------------------------------------

    def _compute_z_scores(self, df: pd.DataFrame) -> pd.DataFrame:
        rt = df["response_time_ms"].values.astype("float64")

        if len(df) < 2:
            df["z_score"] = 0.0
            return df

        z_scores = np.zeros(len(df), dtype="float64")
        services = df["service"].values

        for svc in np.unique(services):
            mask = services == svc
            vals = rt[mask]

            if len(vals) < 2:
                z_scores[mask] = 0.0
                continue

            median = np.median(vals)
            mad = np.median(np.abs(vals - median))

            if mad > 1e-9:
                z = 0.6745 * (vals - median) / mad
            else:
                mean = np.mean(vals)
                std = np.std(vals, ddof=1)
                if std > 1e-9:
                    z = (vals - mean) / std
                else:
                    z = np.zeros_like(vals)

            z_scores[mask] = np.maximum(0.0, z)

        df["z_score"] = np.round(z_scores, 2)
        return df

    # ------------------------------------------------------------------
    # Level 2 — Isolation Forest
    # ------------------------------------------------------------------

    def _isolation_forest(self, df: pd.DataFrame) -> pd.DataFrame:
        n = len(df)
        rolling_auth_count, rolling_auth_rate = self._rolling_auth_stats(df)

        # Build feature matrix (includes explicit 401/403 status flags and burst density)
        features = np.column_stack(
            [
                df["response_time_ms"].values.astype("float64"),
                df["z_score"].values.astype("float64"),
                (df["status_code"].values >= 500).astype("float64"),
                df["status_code"].isin([401, 403]).values.astype("float64"),
                (df["status_code"].values == 401).astype("float64"),
                (df["status_code"].values == 403).astype("float64"),
                rolling_auth_count,
                rolling_auth_rate,
                df["level"].map(_LEVEL_WEIGHT).fillna(1).values.astype("float64"),
                self._rolling_error_rate(df),
                np.log1p(df["message"].astype(str).str.len().values).astype("float64"),
            ]
        )

        if n < 10:
            df["iforest_pred"] = np.int64(1)
            df["anomaly_score"] = 0.0
            return df

        contamination = min(self.contamination, 0.5)
        contamination = max(contamination, 1.0 / n) if n > 0 else 0.05

        iso = IsolationForest(
            n_estimators=200,
            max_samples=min(64, n),
            contamination=contamination,
            random_state=42,
            n_jobs=-1,
        )
        iso.fit(features)

        preds = iso.predict(features).astype("int64")
        raw_scores = iso.decision_function(features)

        inverted = -raw_scores
        smin = inverted.min()
        smax = inverted.max()
        if smax - smin > 1e-9:
            normed = (inverted - smin) / (smax - smin) * 100.0
        else:
            normed = np.zeros_like(inverted)

        df["iforest_pred"] = preds
        df["anomaly_score"] = np.round(normed, 2)
        return df

    # ------------------------------------------------------------------
    # Rolling error & auth burst features
    # ------------------------------------------------------------------

    @staticmethod
    def _rolling_error_rate(df: pd.DataFrame) -> np.ndarray:
        is_err = (df["status_code"].values >= 400).astype("float64")
        series = pd.Series(is_err)
        rolling = series.rolling(window=10, min_periods=1).mean().values
        return rolling.astype("float64")

    @staticmethod
    def _rolling_auth_stats(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        is_auth = df["status_code"].isin([401, 403]).astype("float64")
        series = pd.Series(is_auth.to_numpy(dtype="float64"))
        auth_count = series.rolling(window=10, min_periods=1).sum().to_numpy(dtype="float64")
        auth_rate = series.rolling(window=10, min_periods=1).mean().to_numpy(dtype="float64")
        return auth_count, auth_rate

    # ------------------------------------------------------------------
    # Classification — composite anomaly flag and reason
    # ------------------------------------------------------------------

    def _classify(self, df: pd.DataFrame) -> pd.DataFrame:
        is_5xx = df["status_code"] >= 500
        is_auth = df["status_code"].isin([401, 403])
        z_high = df["z_score"] >= self.z_threshold
        iforest_anom = df["iforest_pred"] == -1
        rolling_auth_count, _ = self._rolling_auth_stats(df)
        auth_burst = is_auth & (rolling_auth_count >= 3)

        df["is_anomaly"] = (
            z_high
            | iforest_anom
            | (is_5xx & (df["response_time_ms"] > 500))
            | auth_burst
        )

        reasons = np.full(len(df), "Normal", dtype=object)

        # Priority order (lowest priority first → overwritten by higher)
        mask_if = iforest_anom & ~z_high & ~is_5xx & ~is_auth
        reasons[mask_if.values] = "Multivariate Anomaly (Isolation Forest)"

        mask_z = z_high & ~is_5xx & ~is_auth
        reasons[mask_z.values] = "High Latency Spike (Z-Score)"

        mask_auth = is_auth & (iforest_anom | z_high | True)
        reasons[mask_auth.values & df["is_anomaly"].values] = "Auth / Brute-Force Pattern (401/403)"

        mask_5xx_only = is_5xx & ~z_high
        reasons[mask_5xx_only.values & df["is_anomaly"].values] = "Server Error (HTTP 5xx)"

        mask_5xx_lat = is_5xx & z_high
        reasons[mask_5xx_lat.values] = "HTTP 5xx + Latency Spike"

        df["anomaly_reason"] = reasons  # reasons is already object dtype (np.full)
        df.loc[~df["is_anomaly"], "anomaly_reason"] = "Normal"
        # Ensure object dtype even on Pandas 3.x which prefers StringDtype
        df["anomaly_reason"] = df["anomaly_reason"].astype(object)

        unique_reasons = pd.unique(df["anomaly_reason"])
        id_map: dict[Any, str] = {}
        name_map: dict[Any, str] = {}
        tactic_map: dict[Any, str] = {}
        for reason in unique_reasons:
            technique = get_mitre_mapping(str(reason))
            if technique is None:
                id_map[reason] = MITRE_NONE_PLACEHOLDER
                name_map[reason] = MITRE_NONE_PLACEHOLDER
                tactic_map[reason] = MITRE_NONE_PLACEHOLDER
            else:
                id_map[reason] = technique.technique_id
                name_map[reason] = technique.technique_name
                tactic_map[reason] = technique.tactic

        df["mitre_id"] = (
            df["anomaly_reason"].map(id_map).fillna(MITRE_NONE_PLACEHOLDER).astype(object)
        )
        df["mitre_technique"] = (
            df["anomaly_reason"].map(name_map).fillna(MITRE_NONE_PLACEHOLDER).astype(object)
        )
        df["mitre_tactic"] = (
            df["anomaly_reason"].map(tactic_map).fillna(MITRE_NONE_PLACEHOLDER).astype(object)
        )

        return df

    # ------------------------------------------------------------------
    # Summary metrics for UI KPI cards
    # ------------------------------------------------------------------

    def get_summary_metrics(self, df: pd.DataFrame) -> dict:
        """Return a dict of aggregated SRE KPIs from an enriched DataFrame.

        Keys
        ----
        total_records : int
        anomaly_count : int
        anomaly_rate_pct : float  (0-100)
        avg_latency_ms : float
        p95_latency_ms : float
        error_rate_pct : float    (status_code >= 400)
        top_anomaly_services : list[str]
        anomaly_reason_counts : dict[str, int]
        mitre_technique_counts : dict[str, int]
        """
        if df.empty:
            return {
                "total_records": 0,
                "anomaly_count": 0,
                "anomaly_rate_pct": 0.0,
                "avg_latency_ms": 0.0,
                "p95_latency_ms": 0.0,
                "error_rate_pct": 0.0,
                "top_anomaly_services": [],
                "anomaly_reason_counts": {},
                "mitre_technique_counts": {},
            }

        total = len(df)
        has_anomaly = "is_anomaly" in df.columns

        if has_anomaly:
            anomaly_df = df[df["is_anomaly"]]
            anomaly_count = len(anomaly_df)
            top_services = (
                anomaly_df
                .groupby("service")
                .size()
                .sort_values(ascending=False)
                .head(5)
                .index.tolist()
            )
            reason_counts = (
                anomaly_df["anomaly_reason"]
                .value_counts()
                .to_dict()
            )
            if (
                "mitre_id" in anomaly_df.columns
                and "mitre_technique" in anomaly_df.columns
            ):
                valid_mitre = anomaly_df[
                    (anomaly_df["mitre_id"] != MITRE_NONE_PLACEHOLDER)
                    & (anomaly_df["mitre_technique"] != MITRE_NONE_PLACEHOLDER)
                ]
                mitre_labels = (
                    valid_mitre["mitre_id"].astype(str)
                    + " · "
                    + valid_mitre["mitre_technique"].astype(str)
                )
                mitre_technique_counts = {
                    str(k): int(v)
                    for k, v in mitre_labels.value_counts().to_dict().items()
                }
            else:
                mitre_technique_counts = {}
        else:
            anomaly_count = 0
            top_services = []
            reason_counts = {}
            mitre_technique_counts = {}

        rt = df["response_time_ms"]
        error_count = int((df["status_code"] >= 400).sum())

        return {
            "total_records": total,
            "anomaly_count": anomaly_count,
            "anomaly_rate_pct": round(anomaly_count / total * 100, 2) if total else 0.0,
            "avg_latency_ms": round(float(rt.mean()), 2) if not rt.empty else 0.0,
            "p95_latency_ms": round(float(rt.quantile(0.95)), 2) if not rt.empty else 0.0,
            "error_rate_pct": round(error_count / total * 100, 2) if total else 0.0,
            "top_anomaly_services": top_services,
            "anomaly_reason_counts": {str(k): int(v) for k, v in reason_counts.items()},
            "mitre_technique_counts": mitre_technique_counts,
        }


# -----------------------------------------------------------------------
# Module-level convenience function
# -----------------------------------------------------------------------


def detect_anomalies(
    df: pd.DataFrame,
    z_threshold: float = 3.0,
    contamination: float = 0.05,
) -> pd.DataFrame:
    """Detect anomalies in a LogSentry DataFrame.

    Returns a copy enriched with ``z_score``, ``iforest_pred``,
    ``anomaly_score``, ``is_anomaly``, ``anomaly_reason``, ``mitre_id``,
    ``mitre_technique``, and ``mitre_tactic``.
    """
    det = AnomalyDetector(z_threshold=z_threshold, contamination=contamination)
    return det.detect(df)


def evaluate_detector(
    df: pd.DataFrame | None = None,
    y_true: Any = None,
    *,
    scenario: str = "mixed_storm",
    num_records: int = 1000,
    seed: int | None = 42,
    z_threshold: float = 3.0,
    contamination: float = 0.15,
    attack_ratio: float = 0.15,
) -> dict[str, Any]:
    """Convenience wrapper delegating to :func:`core.evaluator.evaluate_detector`."""
    from core.evaluator import evaluate_detector as _evaluate_detector

    return _evaluate_detector(
        df=df,
        y_true=y_true,
        scenario=scenario,
        num_records=num_records,
        seed=seed,
        z_threshold=z_threshold,
        contamination=contamination,
        attack_ratio=attack_ratio,
    )
