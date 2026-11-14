"""LogSentry — Synthetic log generator with realistic microservice profiles.

Provides the ``LogGenerator`` class and the convenience function
``generate_logs`` that produce a ``pd.DataFrame`` conforming to the
LogSentry schema contract.
"""

from __future__ import annotations

import random
from typing import Optional

import numpy as np
import pandas as pd


# ---------------------------------------------------------------------------
# Service profiles: (base_latency_ms, latency_std_ms)
# ---------------------------------------------------------------------------
SERVICE_PROFILES: dict[str, tuple[float, float]] = {
    "api-gateway": (25.0, 8.0),
    "auth-service": (40.0, 12.0),
    "payment-gateway": (115.0, 30.0),
    "user-db": (15.0, 5.0),
    "inventory-worker": (55.0, 18.0),
}

SERVICES = list(SERVICE_PROFILES.keys())

NORMAL_PATHS: dict[str, list[str]] = {
    "api-gateway": [
        "GET /api/v1/products",
        "GET /api/v1/users/me",
        "POST /api/v1/orders",
        "GET /api/v1/health",
        "GET /api/v1/search?q=item",
    ],
    "auth-service": [
        "POST /api/v1/auth/login",
        "POST /api/v1/auth/refresh",
        "GET /api/v1/auth/verify",
        "POST /api/v1/auth/logout",
    ],
    "payment-gateway": [
        "POST /api/v1/payments/charge",
        "GET /api/v1/payments/status/txn_8a3f",
        "POST /api/v1/payments/refund",
        "GET /api/v1/payments/methods",
    ],
    "user-db": [
        "SELECT * FROM users WHERE id=$1",
        "UPDATE users SET last_login=NOW() WHERE id=$1",
        "INSERT INTO sessions (user_id, token) VALUES ($1,$2)",
        "SELECT count(*) FROM users",
    ],
    "inventory-worker": [
        "ProcessRestock job_id=4821",
        "SyncWarehouse warehouse=EU-WEST",
        "CheckLowStock threshold=10",
        "RecalcDemandForecast",
    ],
}

SUSPICIOUS_IPS = [
    "185.220.101.42",
    "45.155.205.233",
    "194.163.183.129",
    "91.240.118.73",
    "193.106.191.50",
    "198.98.51.189",
    "171.25.193.25",
    "23.129.64.130",
    "89.163.243.88",
    "77.247.181.163",
]

BRUTE_FORCE_USERNAMES = [
    "admin",
    "root",
    "test",
    "user",
    "administrator",
    "service_account",
    "deploy",
    "api_user",
    "backup",
    "sysadmin",
]

DB_STACKTRACES = [
    "FATAL: remaining connection slots are reserved for non-replication superuser connections",
    "HikariPool-1 - Connection is not available, request timed out after 3000ms",
    "org.postgresql.util.PSQLException: FATAL: too many connections for role 'app_user'",
    "psycopg2.OperationalError: FATAL: sorry, too many clients already",
    "sqlalchemy.exc.TimeoutError: QueuePool limit of size 20 overflow 10 reached, connection timed out after 30.0 seconds",
    "FATAL: the database system is in recovery mode",
    "ERROR: canceling statement due to lock timeout",
    "com.zaxxer.hikari.pool.HikariPool: Timeout waiting for idle object",
    "django.db.utils.OperationalError: connection to server at '10.0.2.15' port 5432 failed: Connection refused",
    "FATAL: password authentication failed for user 'app_user' (pg_hba.conf)",
]


class LogGenerator:
    """Generates synthetic log DataFrames matching the LogSentry schema."""

    def __init__(
        self,
        num_records: int = 1000,
        scenario: str = "normal",
        seed: Optional[int] = None,
    ) -> None:
        self.num_records = max(num_records, 1)
        self.scenario = scenario.lower().strip()
        self.rng = np.random.default_rng(seed)
        if seed is not None:
            random.seed(seed)

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------

    def generate(self) -> pd.DataFrame:
        """Return a DataFrame with the canonical LogSentry columns."""
        if self.scenario == "normal":
            df = self._generate_normal()
        elif self.scenario == "brute_force_401":
            df = self._generate_mixed(inject_brute=True, inject_db=False)
        elif self.scenario == "db_pool_leak_500":
            df = self._generate_mixed(inject_brute=False, inject_db=True)
        elif self.scenario == "mixed_storm":
            df = self._generate_mixed(inject_brute=True, inject_db=True)
        else:
            df = self._generate_normal()

        df = self._finalize(df)
        return df

    # ------------------------------------------------------------------
    # Normal traffic
    # ------------------------------------------------------------------

    def _generate_normal(self) -> pd.DataFrame:
        rows: list[dict] = []
        base_ts = pd.Timestamp.now(tz="UTC") - pd.Timedelta(hours=1)

        for i in range(self.num_records):
            service = self.rng.choice(SERVICES)
            base_lat, lat_std = SERVICE_PROFILES[service]
            ts = base_ts + pd.Timedelta(milliseconds=int(i * 3600_000 / max(self.num_records, 1)))

            roll = self.rng.random()
            if roll < 0.93:
                status_code = 200
                level = "INFO"
                latency = float(max(1.0, self.rng.normal(base_lat, lat_std)))
            elif roll < 0.98:
                status_code = int(self.rng.choice([400, 404]))
                level = "WARN"
                latency = float(max(1.0, self.rng.normal(base_lat, lat_std)))
            else:
                status_code = int(self.rng.choice([500, 502, 503]))
                level = "ERROR"
                latency = float(max(1.0, self.rng.normal(base_lat * 2.5, lat_std * 3.0)))

            message = random.choice(NORMAL_PATHS.get(service, ["request"]))
            rows.append(
                {
                    "timestamp": ts,
                    "service": service,
                    "level": level,
                    "status_code": status_code,
                    "response_time_ms": round(latency, 2),
                    "message": message,
                }
            )
        return pd.DataFrame(rows)

    # ------------------------------------------------------------------
    # Mixed injection (brute-force and / or DB-pool scenarios)
    # ------------------------------------------------------------------

    def _generate_mixed(self, inject_brute: bool, inject_db: bool) -> pd.DataFrame:
        normal_count = int(self.num_records * 0.60)
        anomaly_budget = self.num_records - normal_count

        # Generate the normal baseline first
        saved_num = self.num_records
        self.num_records = normal_count
        df_normal = self._generate_normal()
        self.num_records = saved_num

        anomaly_rows: list[dict] = []
        base_ts = pd.Timestamp.now(tz="UTC") - pd.Timedelta(minutes=40)

        brute_count = 0
        db_count = 0
        if inject_brute and inject_db:
            brute_count = anomaly_budget // 2
            db_count = anomaly_budget - brute_count
        elif inject_brute:
            brute_count = anomaly_budget
        elif inject_db:
            db_count = anomaly_budget

        # --- Brute-force cluster ---
        for i in range(brute_count):
            service = random.choice(["auth-service", "api-gateway"])
            ts = base_ts + pd.Timedelta(seconds=int(i * 0.5))
            ip = random.choice(SUSPICIOUS_IPS)
            user = random.choice(BRUTE_FORCE_USERNAMES)
            status_code = int(self.rng.choice([401, 401, 401, 403]))
            latency = float(self.rng.uniform(10.0, 25.0))
            message = f"POST /api/v1/auth/login failed for user {user} from {ip}"
            level = "WARN" if status_code == 401 else "ERROR"
            anomaly_rows.append(
                {
                    "timestamp": ts,
                    "service": service,
                    "level": level,
                    "status_code": status_code,
                    "response_time_ms": round(latency, 2),
                    "message": message,
                }
            )

        # --- DB pool exhaustion cluster ---
        db_services = ["user-db", "payment-gateway"]
        db_status_codes = [500, 502, 503, 504]
        for i in range(db_count):
            service = random.choice(db_services)
            ts = base_ts + pd.Timedelta(seconds=int(i * 0.8))
            status_code = int(self.rng.choice(db_status_codes))
            latency = float(self.rng.uniform(1500.0, 5200.0))
            stacktrace = random.choice(DB_STACKTRACES)
            level = random.choice(["ERROR", "CRITICAL"])
            anomaly_rows.append(
                {
                    "timestamp": ts,
                    "service": service,
                    "level": level,
                    "status_code": status_code,
                    "response_time_ms": round(latency, 2),
                    "message": stacktrace,
                }
            )

        df_anomalies = pd.DataFrame(anomaly_rows)
        return pd.concat([df_normal, df_anomalies], ignore_index=True)

    # ------------------------------------------------------------------
    # Finalization
    # ------------------------------------------------------------------

    @staticmethod
    def _finalize(df: pd.DataFrame) -> pd.DataFrame:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        df = df.sort_values("timestamp").reset_index(drop=True)
        df["service"] = df["service"].astype(str)
        df["level"] = df["level"].astype(str).str.upper()
        df["status_code"] = df["status_code"].astype("int64")
        df["response_time_ms"] = df["response_time_ms"].astype("float64").fillna(0.0)
        df["response_time_ms"] = df["response_time_ms"].replace([np.inf, -np.inf], 0.0)
        df["message"] = df["message"].astype(str)
        return df


# -----------------------------------------------------------------------
# Module-level convenience function
# -----------------------------------------------------------------------


def generate_logs(
    num_records: int = 1000,
    scenario: str = "normal",
    seed: Optional[int] = None,
) -> pd.DataFrame:
    """Generate a synthetic log DataFrame.

    Parameters
    ----------
    num_records : int
        Number of log lines to produce (clamped to >= 1).
    scenario : str
        One of ``"normal"``, ``"brute_force_401"``,
        ``"db_pool_leak_500"``, ``"mixed_storm"``.
    seed : int | None
        Reproducibility seed for NumPy and stdlib random.

    Returns
    -------
    pd.DataFrame
        DataFrame conforming to the LogSentry schema contract.
    """
    gen = LogGenerator(num_records=num_records, scenario=scenario, seed=seed)
    return gen.generate()
