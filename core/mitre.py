"""MITRE ATT&CK threat mapping for LogSentry anomaly classes and SRE runbooks."""

from __future__ import annotations

from dataclasses import dataclass

MITRE_NONE_PLACEHOLDER = "—"


@dataclass(frozen=True)
class MitreTechnique:
    """Immutable descriptor of a MITRE ATT&CK technique or sub-technique."""

    technique_id: str
    technique_name: str
    tactic: str


MITRE_ATTACK_MAPPING: dict[str, MitreTechnique] = {
    "Auth / Brute-Force Pattern (401/403)": MitreTechnique(
        technique_id="T1110",
        technique_name="Brute Force",
        tactic="Credential Access",
    ),
    "HTTP 5xx + Latency Spike": MitreTechnique(
        technique_id="T1499.003",
        technique_name="Application Exhaustion Flood",
        tactic="Impact",
    ),
    "Server Error (HTTP 5xx)": MitreTechnique(
        technique_id="T1499.004",
        technique_name="Application or System Exploitation",
        tactic="Impact",
    ),
    "High Latency Spike (Z-Score)": MitreTechnique(
        technique_id="T1499",
        technique_name="Endpoint Denial of Service",
        tactic="Impact",
    ),
    "Multivariate Anomaly (Isolation Forest)": MitreTechnique(
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic="Initial Access",
    ),
}

_RUNBOOK_MITRE_MAPPING: dict[str, tuple[MitreTechnique, ...]] = {
    "AUTH-01": (
        MITRE_ATTACK_MAPPING["Auth / Brute-Force Pattern (401/403)"],
    ),
    "DB-01": (
        MITRE_ATTACK_MAPPING["HTTP 5xx + Latency Spike"],
        MITRE_ATTACK_MAPPING["Server Error (HTTP 5xx)"],
        MITRE_ATTACK_MAPPING["High Latency Spike (Z-Score)"],
    ),
}


def get_mitre_mapping(anomaly_reason: str) -> MitreTechnique | None:
    """Return the MITRE ATT&CK technique for an anomaly reason, or None."""
    if not anomaly_reason:
        return None
    normalized = anomaly_reason.strip()
    if not normalized or normalized == "Normal":
        return None
    return MITRE_ATTACK_MAPPING.get(normalized)


def format_mitre_label(anomaly_reason: str) -> str:
    """Format an anomaly reason as a compact MITRE ATT&CK label."""
    technique = get_mitre_mapping(anomaly_reason)
    if technique is None:
        return MITRE_NONE_PLACEHOLDER
    return f"{technique.technique_id} · {technique.technique_name} ({technique.tactic})"


def get_runbook_mitre_techniques(runbook_key: str) -> tuple[MitreTechnique, ...]:
    """Return MITRE ATT&CK techniques associated with an SRE runbook key."""
    if not runbook_key:
        return ()
    return _RUNBOOK_MITRE_MAPPING.get(runbook_key.strip(), ())
