"""LogSentry — Air-Gapped incident report exporter (JSON, HTML, SARIF v2.1.0).

Pure-Python module using strictly standard library facilities plus
``core.mitre``, ``core.responder``, and ``core.stream``.
"""

from __future__ import annotations

import html
import json
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from core.mitre import (
    MITRE_ATTACK_MAPPING,
    MITRE_NONE_PLACEHOLDER,
    get_mitre_mapping,
)
from core.responder import ResponseAction, SafeResponder
from core.stream import StreamAlert

if TYPE_CHECKING:
    import pandas as pd

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_ID = "urn:oasis:names:tc:sarif:2.1.0"


def _extract_records(df: pd.DataFrame | Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract row dictionaries without importing third-party libraries at runtime."""
    if getattr(df, "empty", False):
        return []
    if hasattr(df, "to_dict"):
        return list(df.to_dict(orient="records"))  # type: ignore[union-attr]
    return [{**item} for item in df]


def _format_ts(val: Any) -> str:
    if hasattr(val, "isoformat"):
        return str(val.isoformat())
    return str(val)


def _resolve_actions(
    anomalies: list[dict[str, Any]],
    actions: Sequence[ResponseAction] | None,
) -> list[ResponseAction]:
    if actions is not None:
        return list(actions)
    if not anomalies:
        return []

    alerts: list[StreamAlert] = []
    for row in anomalies:
        reason = str(row.get("anomaly_reason", "Normal"))
        mitre_id = str(row.get("mitre_id", MITRE_NONE_PLACEHOLDER))
        mitre_name = str(row.get("mitre_technique", MITRE_NONE_PLACEHOLDER))
        mitre_tactic = str(row.get("mitre_tactic", MITRE_NONE_PLACEHOLDER))
        if mitre_id == MITRE_NONE_PLACEHOLDER:
            mapped = get_mitre_mapping(reason)
            if mapped is not None:
                mitre_id = mapped.technique_id
                mitre_name = mapped.technique_name
                mitre_tactic = mapped.tactic

        alerts.append(
            StreamAlert(
                timestamp=_format_ts(row.get("timestamp", "")),
                service=str(row.get("service", "unknown")),
                status_code=int(row.get("status_code", 200)),
                response_time_ms=round(float(row.get("response_time_ms", 0.0)), 2),
                anomaly_score=round(float(row.get("anomaly_score", 0.0)), 2),
                anomaly_reason=reason,
                mitre_id=mitre_id,
                mitre_technique=mitre_name,
                mitre_tactic=mitre_tactic,
                template_id=str(row.get("template_id", "TPL-0000")),
                message=str(row.get("message", "")),
            )
        )
    return SafeResponder(dry_run=True).plan_actions(alerts)


def _compile_incident_payload(
    df: pd.DataFrame | Sequence[dict[str, Any]],
    actions: Sequence[ResponseAction] | None = None,
) -> dict[str, Any]:
    records = _extract_records(df)
    total = len(records)
    anomalies = [r for r in records if bool(r.get("is_anomaly", False))]
    anomalies.sort(
        key=lambda r: (
            -float(r.get("anomaly_score", 0.0)),
            _format_ts(r.get("timestamp", "")),
        )
    )
    anomaly_count = len(anomalies)
    error_count = sum(1 for r in records if int(r.get("status_code", 200)) >= 400)
    max_lat = max((float(r.get("response_time_ms", 0.0)) for r in records), default=0.0)

    # MITRE ATT&CK aggregation
    mitre_buckets: dict[tuple[str, str, str], int] = {}
    for row in anomalies:
        reason = str(row.get("anomaly_reason", "Normal"))
        m_id = str(row.get("mitre_id", MITRE_NONE_PLACEHOLDER))
        m_name = str(row.get("mitre_technique", MITRE_NONE_PLACEHOLDER))
        m_tactic = str(row.get("mitre_tactic", MITRE_NONE_PLACEHOLDER))
        if m_id == MITRE_NONE_PLACEHOLDER:
            mapped = get_mitre_mapping(reason)
            if mapped is not None:
                m_id, m_name, m_tactic = (
                    mapped.technique_id,
                    mapped.technique_name,
                    mapped.tactic,
                )
        if m_id != MITRE_NONE_PLACEHOLDER:
            key = (m_id, m_name, m_tactic)
            mitre_buckets[key] = mitre_buckets.get(key, 0) + 1

    mitre_summary = [
        {
            "technique_id": k[0],
            "technique_name": k[1],
            "tactic": k[2],
            "events": cnt,
        }
        for k, cnt in sorted(mitre_buckets.items(), key=lambda item: (-item[1], item[0][0]))
    ]

    # Drain template aggregation
    tpl_buckets: dict[tuple[str, str], list[int]] = {}
    for row in records:
        tpl_id = str(row.get("template_id", "")).strip()
        tpl_pat = str(row.get("log_template", "")).strip()
        if not tpl_id:
            continue
        pair = (tpl_id, tpl_pat)
        slot = tpl_buckets.get(pair)
        if slot is None:
            slot = [0, 0]
            tpl_buckets[pair] = slot
        slot[0] += 1
        if bool(row.get("is_anomaly", False)):
            slot[1] += 1

    top_templates = [
        {
            "template_id": k[0],
            "log_template": k[1],
            "hits": counts[0],
            "anomalies": counts[1],
        }
        for k, counts in sorted(
            tpl_buckets.items(), key=lambda item: (-item[1][0], item[0][0])
        )[:25]
    ]

    resolved_actions = _resolve_actions(anomalies, actions)

    serialized_anomalies = [
        {
            "timestamp": _format_ts(row.get("timestamp", "")),
            "service": str(row.get("service", "unknown")),
            "level": str(row.get("level", "INFO")),
            "status_code": int(row.get("status_code", 200)),
            "response_time_ms": round(float(row.get("response_time_ms", 0.0)), 2),
            "z_score": round(float(row.get("z_score", 0.0)), 2),
            "anomaly_score": round(float(row.get("anomaly_score", 0.0)), 2),
            "anomaly_reason": str(row.get("anomaly_reason", "Normal")),
            "mitre_id": str(row.get("mitre_id", MITRE_NONE_PLACEHOLDER)),
            "mitre_technique": str(row.get("mitre_technique", MITRE_NONE_PLACEHOLDER)),
            "mitre_tactic": str(row.get("mitre_tactic", MITRE_NONE_PLACEHOLDER)),
            "template_id": str(row.get("template_id", "—")),
            "message": str(row.get("message", "")),
        }
        for row in anomalies
    ]

    return {
        "report_version": "2.1.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "air_gapped": True,
        "summary": {
            "total_records": total,
            "anomaly_count": anomaly_count,
            "anomaly_rate_pct": round(anomaly_count / total * 100.0, 2) if total else 0.0,
            "error_rate_pct": round(error_count / total * 100.0, 2) if total else 0.0,
            "max_latency_ms": round(max_lat, 2),
        },
        "mitre_attack_coverage": mitre_summary,
        "top_drain_templates": top_templates,
        "remediation_actions": [asdict(act) for act in resolved_actions],
        "anomalies": serialized_anomalies,
    }


def export_json(
    df: pd.DataFrame | Sequence[dict[str, Any]],
    actions: Sequence[ResponseAction] | None = None,
) -> str:
    """Export machine-readable UTF-8 JSON incident report."""
    payload = _compile_incident_payload(df, actions=actions)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def export_html(
    df: pd.DataFrame | Sequence[dict[str, Any]],
    actions: Sequence[ResponseAction] | None = None,
) -> str:
    """Export self-contained Air-Gapped HTML incident report with strict ``html.escape``."""
    payload = _compile_incident_payload(df, actions=actions)
    summary = payload["summary"]
    esc = _esc

    mitre_rows = "".join(
        "<tr>"
        f"<td><code>{esc(m['technique_id'])}</code></td>"
        f"<td>{esc(m['technique_name'])}</td>"
        f"<td>{esc(m['tactic'])}</td>"
        f"<td>{int(m['events'])}</td>"
        "</tr>"
        for m in payload["mitre_attack_coverage"]
    ) or "<tr><td colspan='4'>No MITRE ATT&amp;CK threats flagged.</td></tr>"

    tpl_rows = "".join(
        "<tr>"
        f"<td><code>{esc(t['template_id'])}</code></td>"
        f"<td><code>{esc(t['log_template'])}</code></td>"
        f"<td>{int(t['hits'])}</td>"
        f"<td>{int(t['anomalies'])}</td>"
        "</tr>"
        for t in payload["top_drain_templates"]
    ) or "<tr><td colspan='4'>No Drain templates extracted.</td></tr>"

    act_rows = "".join(
        "<tr>"
        f"<td><code>{esc(a['runbook_id'])}</code></td>"
        f"<td><code>{esc(a['mitre_id'])}</code></td>"
        f"<td>{esc(a['target'])}</td>"
        f"<td>{esc(a['status'])}</td>"
        f"<td><code>{esc(a['command'])}</code></td>"
        "</tr>"
        for a in payload["remediation_actions"]
    ) or "<tr><td colspan='5'>No dry-run remediation actions required.</td></tr>"

    anom_rows = "".join(
        "<tr>"
        f"<td>{esc(a['timestamp'])}</td>"
        f"<td>{esc(a['service'])}</td>"
        f"<td>{int(a['status_code'])}</td>"
        f"<td>{float(a['response_time_ms']):.1f}</td>"
        f"<td>{float(a['anomaly_score']):.1f}</td>"
        f"<td><code>{esc(a['mitre_id'])}</code></td>"
        f"<td><code>{esc(a['template_id'])}</code></td>"
        f"<td>{esc(a['anomaly_reason'])}</td>"
        f"<td><code>{esc(a['message'])}</code></td>"
        "</tr>"
        for a in payload["anomalies"][:200]
    ) or "<tr><td colspan='9'>System nominal — zero anomalies detected.</td></tr>"

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "  <title>LogSentry v2.1 // Air-Gapped Incident Report</title>\n"
        "  <style>\n"
        "    body { background:#0B0F19; color:#F8FAFC; font-family:system-ui,-apple-system,sans-serif; margin:24px; }\n"
        "    h1, h2 { color:#06B6D4; margin-bottom:8px; }\n"
        "    .meta { color:#9CA3AF; font-size:0.88rem; margin-bottom:18px; }\n"
        "    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }\n"
        "    .kpi { background:#111827; border:1px solid #1F2937; border-left:3px solid #06B6D4; border-radius:6px; padding:12px; }\n"
        "    .kpi-label { color:#9CA3AF; font-size:0.78rem; text-transform:uppercase; }\n"
        "    .kpi-val { font-size:1.35rem; font-weight:700; margin-top:4px; }\n"
        "    table { width:100%; border-collapse:collapse; background:#111827; margin-bottom:22px; font-size:0.85rem; }\n"
        "    th, td { border:1px solid #1F2937; padding:8px 10px; text-align:left; vertical-align:top; }\n"
        "    th { background:#1F2937; color:#06B6D4; }\n"
        "    code { font-family:ui-monospace,Consolas,monospace; color:#E2E8F0; word-break:break-all; }\n"
        "    .pill { display:inline-block; padding:2px 8px; border-radius:4px; background:#064E3B; color:#6EE7B7; font-size:0.75rem; }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <h1>LogSentry v2.1 — Incident &amp; Anomaly Report</h1>\n"
        f"  <div class=\"meta\">Generated (UTC): {esc(payload['generated_at_utc'])} "
        "· <span class=\"pill\">AIR-GAPPED / ZERO EGRESS</span> "
        "· <span class=\"pill\">DRY-RUN ONLY</span></div>\n"
        "  <div class=\"kpis\">\n"
        f"    <div class=\"kpi\"><div class=\"kpi-label\">Total Events</div><div class=\"kpi-val\">{int(summary['total_records']):,}</div></div>\n"
        f"    <div class=\"kpi\"><div class=\"kpi-label\">Anomalies</div><div class=\"kpi-val\">{int(summary['anomaly_count']):,}</div></div>\n"
        f"    <div class=\"kpi\"><div class=\"kpi-label\">Threat Rate</div><div class=\"kpi-val\">{float(summary['anomaly_rate_pct']):.2f}%</div></div>\n"
        f"    <div class=\"kpi\"><div class=\"kpi-label\">Max Latency</div><div class=\"kpi-val\">{float(summary['max_latency_ms']):.1f} ms</div></div>\n"
        "  </div>\n"
        "  <h2>MITRE ATT&amp;CK Coverage</h2>\n"
        "  <table><thead><tr><th>Technique ID</th><th>Technique</th><th>Tactic</th><th>Events</th></tr></thead>"
        f"<tbody>{mitre_rows}</tbody></table>\n"
        "  <h2>SafeResponder Dry-Run Remediation Plan</h2>\n"
        "  <table><thead><tr><th>Runbook</th><th>MITRE</th><th>Target</th><th>Status</th><th>Command (Dry-Run)</th></tr></thead>"
        f"<tbody>{act_rows}</tbody></table>\n"
        "  <h2>Top Drain Log Templates</h2>\n"
        "  <table><thead><tr><th>Template ID</th><th>Pattern</th><th>Hits</th><th>Anomalies</th></tr></thead>"
        f"<tbody>{tpl_rows}</tbody></table>\n"
        "  <h2>Detected Anomalies (Top 200 by Score)</h2>\n"
        "  <table><thead><tr><th>Timestamp</th><th>Service</th><th>Status</th><th>Latency (ms)</th><th>Score</th><th>MITRE</th><th>Template</th><th>Classification</th><th>Message</th></tr></thead>"
        f"<tbody>{anom_rows}</tbody></table>\n"
        "</body>\n"
        "</html>\n"
    )


def export_sarif(
    df: pd.DataFrame | Sequence[dict[str, Any]],
    actions: Sequence[ResponseAction] | None = None,
) -> str:
    """Export OASIS SARIF v2.1.0 JSON report with MITRE ATT&CK rules and anomaly results."""
    payload = _compile_incident_payload(df, actions=actions)

    rules: list[dict[str, Any]] = []
    known_rule_ids: set[str] = set()
    for reason, tech in MITRE_ATTACK_MAPPING.items():
        if tech.technique_id in known_rule_ids:
            continue
        known_rule_ids.add(tech.technique_id)
        rules.append(
            {
                "id": tech.technique_id,
                "name": tech.technique_name,
                "shortDescription": {
                    "text": f"{tech.technique_name} ({tech.tactic})"
                },
                "fullDescription": {
                    "text": (
                        f"LogSentry ML/statistical detection mapped to MITRE ATT&CK "
                        f"{tech.technique_id}: {tech.technique_name} ({tech.tactic})."
                    )
                },
                "defaultConfiguration": {
                    "level": "error" if tech.tactic == "Impact" else "warning"
                },
                "properties": {
                    "tactic": tech.tactic,
                    "defaultAnomalyClass": reason,
                },
            }
        )

    fallback_rule_id = "LOGSENTRY-ANOMALY"
    rules.append(
        {
            "id": fallback_rule_id,
            "name": "Generic Log Anomaly",
            "shortDescription": {"text": "Unmapped log anomaly"},
            "defaultConfiguration": {"level": "warning"},
        }
    )

    results: list[dict[str, Any]] = []
    for idx, anom in enumerate(payload["anomalies"], start=1):
        reason = str(anom["anomaly_reason"])
        rule_id = str(anom["mitre_id"])
        if rule_id not in known_rule_ids:
            mapped = get_mitre_mapping(reason)
            rule_id = mapped.technique_id if mapped is not None else fallback_rule_id

        status_code = int(anom["status_code"])
        score = float(anom["anomaly_score"])
        sev_upper = str(anom.get("level", "WARN")).upper()
        sarif_level = (
            "error"
            if (status_code >= 500 or score >= 80.0 or sev_upper in ("ERROR", "CRITICAL"))
            else "warning"
        )

        service = str(anom["service"])
        results.append(
            {
                "ruleId": rule_id,
                "level": sarif_level,
                "message": {
                    "text": (
                        f"[{reason}] service={service} status={status_code} "
                        f"latency={float(anom['response_time_ms']):.1f}ms: {anom['message']}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"logs://{service}"},
                            "region": {"startLine": idx},
                        }
                    }
                ],
                "properties": {
                    "timestamp": anom["timestamp"],
                    "service": service,
                    "status_code": status_code,
                    "response_time_ms": anom["response_time_ms"],
                    "z_score": anom["z_score"],
                    "anomaly_score": score,
                    "anomaly_reason": reason,
                    "mitre_tactic": anom["mitre_tactic"],
                    "template_id": anom["template_id"],
                },
            }
        )

    sarif_doc = {
        "$schema": SARIF_SCHEMA_ID,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LogSentry",
                        "version": "2.1.0",
                        "semanticVersion": "2.1.0",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "generatedAtUtc": payload["generated_at_utc"],
                    "summary": payload["summary"],
                    "remediationActions": payload["remediation_actions"],
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)
