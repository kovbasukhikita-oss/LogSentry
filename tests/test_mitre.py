"""Unit tests for core.mitre MITRE ATT&CK mappings."""

from __future__ import annotations

import re

import pytest

from core.mitre import (
    MITRE_ATTACK_MAPPING,
    MITRE_NONE_PLACEHOLDER,
    MitreTechnique,
    format_mitre_label,
    get_mitre_mapping,
    get_runbook_mitre_techniques,
)

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

EXPECTED_REASONS = {
    "Auth / Brute-Force Pattern (401/403)": (
        "T1110",
        "Brute Force",
        "Credential Access",
    ),
    "HTTP 5xx + Latency Spike": (
        "T1499.003",
        "Application Exhaustion Flood",
        "Impact",
    ),
    "Server Error (HTTP 5xx)": (
        "T1499.004",
        "Application or System Exploitation",
        "Impact",
    ),
    "High Latency Spike (Z-Score)": (
        "T1499",
        "Endpoint Denial of Service",
        "Impact",
    ),
    "Multivariate Anomaly (Isolation Forest)": (
        "T1190",
        "Exploit Public-Facing Application",
        "Initial Access",
    ),
}


def test_mapping_covers_all_five_classes_and_valid_ids() -> None:
    assert set(MITRE_ATTACK_MAPPING.keys()) == set(EXPECTED_REASONS.keys())
    for reason, expected in EXPECTED_REASONS.items():
        technique = MITRE_ATTACK_MAPPING[reason]
        assert isinstance(technique, MitreTechnique)
        assert TECHNIQUE_ID_RE.match(technique.technique_id)
        assert (
            technique.technique_id,
            technique.technique_name,
            technique.tactic,
        ) == expected
        assert get_mitre_mapping(reason) == technique
        assert get_mitre_mapping(f"  {reason}  ") == technique


@pytest.mark.parametrize("reason", ["Normal", "  Normal  ", "", "   ", "Unknown Reason"])
def test_get_mitre_mapping_and_label_edge_cases(reason: str) -> None:
    assert get_mitre_mapping(reason) is None
    assert format_mitre_label(reason) == MITRE_NONE_PLACEHOLDER
    assert format_mitre_label(reason) == "—"


def test_format_mitre_label_known_reasons() -> None:
    assert (
        format_mitre_label("Auth / Brute-Force Pattern (401/403)")
        == "T1110 · Brute Force (Credential Access)"
    )
    assert (
        format_mitre_label("HTTP 5xx + Latency Spike")
        == "T1499.003 · Application Exhaustion Flood (Impact)"
    )
    assert (
        format_mitre_label("Multivariate Anomaly (Isolation Forest)")
        == "T1190 · Exploit Public-Facing Application (Initial Access)"
    )


def test_get_runbook_mitre_techniques() -> None:
    auth_techniques = get_runbook_mitre_techniques("AUTH-01")
    assert [t.technique_id for t in auth_techniques] == ["T1110"]

    db_techniques = get_runbook_mitre_techniques("DB-01")
    assert [t.technique_id for t in db_techniques] == [
        "T1499.003",
        "T1499.004",
        "T1499",
    ]

    assert get_runbook_mitre_techniques("UNKNOWN-99") == ()
    assert get_runbook_mitre_techniques("") == ()
