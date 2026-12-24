"""LogSentry — ML anomaly detection engine.

Two-level pipeline:
1.  **Grouped Hybrid Z-Score** — robust (median / MAD) per-service
    deviation of ``response_time_ms``, with classical fallback.
2.  **Multivariate Isolation Forest** — 11-feature ``float32`` matrix
    capturing latency spikes, error bursts, explicit 401/403 auth-burst
    counts and rates, and message length anomalies.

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
# Constants & precomputed lookup tables
# ---------------------------------------------------------------------------

_ROLLING_WINDOW: int = 10
_SMALL_BATCH_THRESHOLD: int = 10_000
_N_ESTIMATORS_SMALL: int = 200
_N_ESTIMATORS_LARGE: int = 150
_MAX_SAMPLES: int = 64
_MAX_FIT_SAMPLES: int = 100_000

_LEVEL_WEIGHT: dict[str, int] = {
    "DEBUG": 0,
    "INFO": 1,
    "WARN": 2,
    "ERROR": 3,
    "CRITICAL": 4,
}
_LEVEL_INDEX: pd.Index = pd.Index(["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"])

# Integer reason codes 0..5 used by vectorized classification
_REASON_CATEGORIES: tuple[str, ...] = (
    "Normal",
    "Multivariate Anomaly (Isolation Forest)",
    "High Latency Spike (Z-Score)",
    "Auth / Brute-Force Pattern (401/403)",
    "Server Error (HTTP 5xx)",
    "HTTP 5xx + Latency Spike",
)

_REASON_LUT: np.ndarray = np.array(_REASON_CATEGORIES, dtype=object)
_MITRE_ID_LUT: np.ndarray = np.array(
    [
        tech.technique_id
        if (tech := get_mitre_mapping(reason)) is not None
        else MITRE_NONE_PLACEHOLDER
        for reason in _REASON_CATEGORIES
    ],
    dtype=object,
)
_MITRE_NAME_LUT: np.ndarray = np.array(
    [
        tech.technique_name
        if (tech := get_mitre_mapping(reason)) is not None
        else MITRE_NONE_PLACEHOLDER
        for reason in _REASON_CATEGORIES
    ],
    dtype=object,
)
_MITRE_TACTIC_LUT: np.ndarray = np.array(
    [
        tech.tactic
        if (tech := get_mitre_mapping(reason)) is not None
        else MITRE_NONE_PLACEHOLDER
        for reason in _REASON_CATEGORIES
    ],
    dtype=object,
)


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

        # Precompute status masks & O(n) rolling auth stats once for both stages
        status = df["status_code"].to_numpy(dtype=np.int64, copy=False)
        is_5xx = status >= 500
        is_401 = status == 401
        is_403 = status == 403
        is_auth = is_401 | is_403
        rolling_auth_count, rolling_auth_rate = self._rolling_sum_and_mean(is_auth)

        # Level 2 — Isolation Forest
        df = self._isolation_forest(
            df,
            status=status,
            is_5xx=is_5xx,
            is_401=is_401,
            is_403=is_403,
            is_auth=is_auth,
            rolling_auth_count=rolling_auth_count,
            rolling_auth_rate=rolling_auth_rate,
        )

        # Composite flag, reason & MITRE ATT&CK enrichment
        df = self._classify(
            df,
            is_5xx=is_5xx,
            is_auth=is_auth,
            rolling_auth_count=rolling_auth_count,
        )

        return df

    # ------------------------------------------------------------------
    # Level 1 — Grouped robust Z-score
    # ------------------------------------------------------------------

    def _compute_z_scores(self, df: pd.DataFrame) -> pd.DataFrame:
        n = len(df)
        if n < 2:
            df["z_score"] = np.zeros(n, dtype=np.float64)
            return df

        rt = df["response_time_ms"].to_numpy(dtype=np.float64, copy=False)
        z_scores = np.zeros(n, dtype=np.float64)
        codes, uniques = pd.factorize(df["service"], sort=False)
        n_groups = len(uniques)

        if n_groups == 1:
            groups: list[Any] = [slice(None)]
        elif n_groups <= 32:
            groups = [codes == g for g in range(n_groups)]
        else:
            order = np.argsort(codes, kind="mergesort")
            splits = np.flatnonzero(np.diff(codes[order])) + 1
            groups = np.split(order, splits)

        for idx in groups:
            vals = rt[idx]
            if len(vals) < 2:
                continue

            median = float(np.median(vals))
            mad = float(np.median(np.abs(vals - median)))

            if mad > 1e-9:
                z = 0.6745 * (vals - median) / mad
            else:
                mean = float(np.mean(vals))
                std = float(np.std(vals, ddof=1))
                if std > 1e-9:
                    z = (vals - mean) / std
                else:
                    continue

            z_scores[idx] = np.maximum(0.0, z)

        np.round(z_scores, 2, out=z_scores)
        df["z_score"] = z_scores
        return df

    # ------------------------------------------------------------------
    # Level 2 — Isolation Forest
    # ------------------------------------------------------------------

    def _isolation_forest(
        self,
        df: pd.DataFrame,
        *,
        status: np.ndarray | None = None,
        is_5xx: np.ndarray | None = None,
        is_401: np.ndarray | None = None,
        is_403: np.ndarray | None = None,
        is_auth: np.ndarray | None = None,
        rolling_auth_count: np.ndarray | None = None,
        rolling_auth_rate: np.ndarray | None = None,
    ) -> pd.DataFrame:
        n = len(df)
        if n < 10:
            df["iforest_pred"] = np.ones(n, dtype=np.int64)
            df["anomaly_score"] = np.zeros(n, dtype=np.float64)
            return df

        if status is None:
            status = df["status_code"].to_numpy(dtype=np.int64, copy=False)
        if is_5xx is None:
            is_5xx = status >= 500
        if is_401 is None:
            is_401 = status == 401
        if is_403 is None:
            is_403 = status == 403
        if is_auth is None:
            is_auth = is_401 | is_403
        if rolling_auth_count is None or rolling_auth_rate is None:
            rolling_auth_count, rolling_auth_rate = self._rolling_sum_and_mean(is_auth)

        _, rolling_err_rate = self._rolling_sum_and_mean(status >= 400)

        # Preallocate contiguous float32 feature matrix (avoids float64->float32 copy in sklearn)
        features = np.empty((n, 11), dtype=np.float32)
        features[:, 0] = df["response_time_ms"].to_numpy(dtype=np.float32, copy=False)
        features[:, 1] = df["z_score"].to_numpy(dtype=np.float32, copy=False)
        features[:, 2] = is_5xx
        features[:, 3] = is_auth
        features[:, 4] = is_401
        features[:, 5] = is_403
        features[:, 6] = rolling_auth_count
        features[:, 7] = rolling_auth_rate

        lvl_idx = _LEVEL_INDEX.get_indexer(df["level"])
        features[:, 8] = np.where(lvl_idx < 0, 1, lvl_idx)
        features[:, 9] = rolling_err_rate

        msg_series = df["message"]
        if pd.api.types.is_string_dtype(msg_series.dtype) or msg_series.dtype == object:
            msg_lens = msg_series.str.len().fillna(0).to_numpy(dtype=np.float32)
        else:
            msg_lens = msg_series.astype(str).str.len().to_numpy(dtype=np.float32)
        np.log1p(msg_lens, out=features[:, 10])

        contamination = min(self.contamination, 0.5)
        contamination = max(contamination, 1.0 / n) if n > 0 else 0.05

        n_estimators = (
            _N_ESTIMATORS_SMALL if n <= _SMALL_BATCH_THRESHOLD else _N_ESTIMATORS_LARGE
        )

        if n > _MAX_FIT_SAMPLES:
            rng = np.random.default_rng(42)
            fit_idx = np.sort(rng.choice(n, size=_MAX_FIT_SAMPLES, replace=False))
            fit_features = features[fit_idx]
        else:
            fit_features = features

        # Fit with contamination="auto" so sklearn skips a redundant internal score_samples()
        # pass; we then score all n rows once and compute the exact quantile offset (algebraically
        # identical to iso.decision_function(features)).
        iso = IsolationForest(
            n_estimators=n_estimators,
            max_samples=min(_MAX_SAMPLES, len(fit_features)),
            contamination="auto",
            random_state=42,
            n_jobs=1,
        )
        iso.fit(fit_features)

        scores = iso.score_samples(features)
        offset = float(np.percentile(scores, 100.0 * contamination))
        iso.offset_ = offset
        raw_scores = scores - offset

        preds = np.where(raw_scores < 0.0, -1, 1).astype(np.int64)

        inverted = -raw_scores
        smin = float(inverted.min())
        smax = float(inverted.max())
        if smax - smin > 1e-9:
            normed = np.round((inverted - smin) / (smax - smin) * 100.0, 2)
        else:
            normed = np.zeros(n, dtype=np.float64)

        df["iforest_pred"] = preds
        df["anomaly_score"] = normed
        return df

    # ------------------------------------------------------------------
    # Rolling error & auth burst features (O(n) cumulative sum)
    # ------------------------------------------------------------------

    @staticmethod
    def _rolling_sum_and_mean(
        flag: np.ndarray,
        window: int = _ROLLING_WINDOW,
    ) -> tuple[np.ndarray, np.ndarray]:
        n = len(flag)
        if n == 0:
            return np.empty(0, dtype=np.int32), np.empty(0, dtype=np.float32)

        csum = np.cumsum(flag, dtype=np.int32)
        if n > window:
            win_sum = np.empty(n, dtype=np.int32)
            win_sum[:window] = csum[:window]
            win_sum[window:] = csum[window:] - csum[:-window]
        else:
            win_sum = csum

        win_mean = np.empty(n, dtype=np.float32)
        head = min(n, window)
        win_mean[:head] = win_sum[:head] / np.arange(1, head + 1, dtype=np.float32)
        if n > window:
            win_mean[window:] = win_sum[window:] * np.float32(1.0 / window)
        return win_sum, win_mean

    @staticmethod
    def _rolling_error_rate(df: pd.DataFrame) -> np.ndarray:
        is_err = df["status_code"].to_numpy(dtype=np.int64, copy=False) >= 400
        _, err_rate = AnomalyDetector._rolling_sum_and_mean(is_err)
        return err_rate.astype(np.float64)

    @staticmethod
    def _rolling_auth_stats(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        status = df["status_code"].to_numpy(dtype=np.int64, copy=False)
        is_auth = (status == 401) | (status == 403)
        auth_count, auth_rate = AnomalyDetector._rolling_sum_and_mean(is_auth)
        return auth_count.astype(np.float64), auth_rate.astype(np.float64)

    # ------------------------------------------------------------------
    # Classification — composite anomaly flag, reason & MITRE LUTs
    # ------------------------------------------------------------------

    def _classify(
        self,
        df: pd.DataFrame,
        *,
        is_5xx: np.ndarray | None = None,
        is_auth: np.ndarray | None = None,
        rolling_auth_count: np.ndarray | None = None,
    ) -> pd.DataFrame:
        n = len(df)
        if is_5xx is None or is_auth is None:
            status = df["status_code"].to_numpy(dtype=np.int64, copy=False)
            is_5xx = status >= 500
            is_auth = (status == 401) | (status == 403)
        if rolling_auth_count is None:
            rolling_auth_count, _ = self._rolling_sum_and_mean(is_auth)

        rt = df["response_time_ms"].to_numpy(dtype=np.float64, copy=False)
        z_scores = df["z_score"].to_numpy(dtype=np.float64, copy=False)
        iforest_pred = df["iforest_pred"].to_numpy(dtype=np.int64, copy=False)

        z_high = z_scores >= self.z_threshold
        iforest_anom = iforest_pred == -1
        auth_burst = is_auth & (rolling_auth_count >= 3)

        is_anomaly = z_high | iforest_anom | (is_5xx & (rt > 500.0)) | auth_burst

        # Integer reason codes 0..5 (lowest priority first -> overwritten by higher)
        codes = np.zeros(n, dtype=np.intp)
        codes[iforest_anom & ~z_high & ~is_5xx & ~is_auth] = 1
        codes[z_high & ~is_5xx & ~is_auth] = 2
        codes[is_auth & is_anomaly] = 3
        codes[is_5xx & ~z_high & is_anomaly] = 4
        codes[is_5xx & z_high] = 5
        codes[~is_anomaly] = 0

        idx = df.index
        df["is_anomaly"] = is_anomaly
        df["anomaly_reason"] = pd.Series(_REASON_LUT[codes], index=idx, dtype=object)
        df["mitre_id"] = pd.Series(_MITRE_ID_LUT[codes], index=idx, dtype=object)
        df["mitre_technique"] = pd.Series(_MITRE_NAME_LUT[codes], index=idx, dtype=object)
        df["mitre_tactic"] = pd.Series(_MITRE_TACTIC_LUT[codes], index=idx, dtype=object)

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
