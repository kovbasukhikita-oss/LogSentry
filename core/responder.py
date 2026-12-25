"""LogSentry — Dry-run incident responder and opt-in Air-Gapped webhook notifier."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.stream import StreamAlert

_IPV4_CANDIDATE_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_SAFE_TEMPLATE_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _extract_valid_ipv4s(text: str) -> list[str]:
    """Return valid IPv4 addresses (0-255 octets) found in *text*, preserving order."""
    found: list[str] = []
    for match in _IPV4_CANDIDATE_RE.finditer(text):
        candidate = match.group(1)
        octets = candidate.split(".")
        if len(octets) == 4 and all(0 <= int(part) <= 255 for part in octets):
            if candidate not in found:
                found.append(candidate)
    return found


@dataclass(frozen=True)
class ResponseAction:
    """Immutable defensive remediation recommendation logged by :class:`SafeResponder`."""

    timestamp: str
    runbook_id: str
    mitre_id: str
    target: str
    command: str
    dry_run: bool
    status: str


class SafeResponder:
    """Generates dry-run defensive remediation plans without executing OS commands."""

    def __init__(
        self,
        dry_run: bool = True,
        audit_log_path: Path | str | None = None,
        *,
        allow_live_execution: bool = False,
    ) -> None:
        if not dry_run and not allow_live_execution:
            raise PermissionError(
                "SafeResponder blocks live host execution by default: "
                "dry_run=False requires explicit allow_live_execution=True."
            )
        self.dry_run = dry_run
        self.audit_log_path = (
            Path(audit_log_path) if audit_log_path is not None else None
        )

    def plan_actions(self, alerts: Sequence[StreamAlert]) -> list[ResponseAction]:
        """Translate *alerts* into deduplicated dry-run remediation actions."""
        if not alerts:
            return []

        actions: list[ResponseAction] = []
        seen_keys: set[tuple[str, str, str]] = set()
        default_status = "DRY_RUN_LOGGED" if self.dry_run else "SKIPPED"

        for alert in alerts:
            ts = alert.timestamp or datetime.now(UTC).isoformat()
            mitre_id = alert.mitre_id.strip()

            if mitre_id == "T1110":
                ips = _extract_valid_ipv4s(alert.message)
                if not ips:
                    ips = _extract_valid_ipv4s(alert.service)

                if ips:
                    for ip in ips:
                        dedup_key = ("AUTH-01", mitre_id, ip)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        actions.append(
                            ResponseAction(
                                timestamp=ts,
                                runbook_id="AUTH-01",
                                mitre_id=mitre_id,
                                target=ip,
                                command=f"deny {ip}; # nginx -s reload (DRY-RUN)",
                                dry_run=self.dry_run,
                                status=default_status,
                            )
                        )
                else:
                    svc = alert.service.strip()
                    if _SAFE_SERVICE_RE.fullmatch(svc):
                        dedup_key = ("AUTH-01", mitre_id, svc)
                        if dedup_key not in seen_keys:
                            seen_keys.add(dedup_key)
                            actions.append(
                                ResponseAction(
                                    timestamp=ts,
                                    runbook_id="AUTH-01",
                                    mitre_id=mitre_id,
                                    target=svc,
                                    command=f"# rate-limit auth endpoint on {svc} (DRY-RUN)",
                                    dry_run=self.dry_run,
                                    status=default_status,
                                )
                            )
                    else:
                        actions.append(
                            ResponseAction(
                                timestamp=ts,
                                runbook_id="AUTH-01",
                                mitre_id=mitre_id,
                                target="<rejected-unsafe-target>",
                                command="# SKIPPED: unsafe service identifier rejected",
                                dry_run=self.dry_run,
                                status="SKIPPED",
                            )
                        )

            elif mitre_id in ("T1499", "T1499.003", "T1499.004"):
                svc = alert.service.strip()
                if _SAFE_SERVICE_RE.fullmatch(svc):
                    dedup_key = ("DB-01", mitre_id, svc)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    actions.append(
                        ResponseAction(
                            timestamp=ts,
                            runbook_id="DB-01",
                            mitre_id=mitre_id,
                            target=svc,
                            command=(
                                f"kubectl rollout status deployment/{svc} -n production "
                                "# pool & 5xx check (DRY-RUN)"
                            ),
                            dry_run=self.dry_run,
                            status=default_status,
                        )
                    )
                else:
                    dedup_key = ("DB-01", mitre_id, "<rejected-unsafe-target>")
                    if dedup_key not in seen_keys:
                        seen_keys.add(dedup_key)
                        actions.append(
                            ResponseAction(
                                timestamp=ts,
                                runbook_id="DB-01",
                                mitre_id=mitre_id,
                                target="<rejected-unsafe-target>",
                                command="# SKIPPED: unsafe service identifier rejected",
                                dry_run=self.dry_run,
                                status="SKIPPED",
                            )
                        )

            elif mitre_id == "T1190":
                svc = alert.service.strip()
                tpl = alert.template_id.strip() or "TPL-0000"
                if _SAFE_SERVICE_RE.fullmatch(svc) and _SAFE_TEMPLATE_RE.fullmatch(tpl):
                    dedup_key = ("APP-01", mitre_id, f"{svc}:{tpl}")
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)
                    actions.append(
                        ResponseAction(
                            timestamp=ts,
                            runbook_id="APP-01",
                            mitre_id=mitre_id,
                            target=svc,
                            command=(
                                f"# audit suspicious pattern {tpl} on service {svc} "
                                "(DRY-RUN)"
                            ),
                            dry_run=self.dry_run,
                            status=default_status,
                        )
                    )
                else:
                    dedup_key = ("APP-01", mitre_id, "<rejected-unsafe-target>")
                    if dedup_key not in seen_keys:
                        seen_keys.add(dedup_key)
                        actions.append(
                            ResponseAction(
                                timestamp=ts,
                                runbook_id="APP-01",
                                mitre_id=mitre_id,
                                target="<rejected-unsafe-target>",
                                command="# SKIPPED: unsafe identifier rejected",
                                dry_run=self.dry_run,
                                status="SKIPPED",
                            )
                        )

        if self.audit_log_path is not None and actions:
            self._append_audit_log(actions)

        return actions

    def _append_audit_log(self, actions: Sequence[ResponseAction]) -> None:
        assert self.audit_log_path is not None
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = "".join(
            json.dumps(asdict(act), ensure_ascii=False) + "\n" for act in actions
        )
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(serialized)


def _validate_http_url(url: str) -> str:
    """Validate that *url* uses strictly ``http://`` or ``https://`` scheme."""
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid webhook URL scheme {parsed.scheme!r}: only 'http' and 'https' are allowed."
        )
    return cleaned


class WebhookNotifier:
    """Air-Gapped-by-default JSON webhook notifier (`enabled=False` unless explicitly opted in)."""

    def __init__(
        self,
        webhook_url: str | None = None,
        enabled: bool = False,
        timeout_sec: float = 5.0,
    ) -> None:
        self.webhook_url = webhook_url
        self.enabled = enabled
        self.timeout_sec = timeout_sec

        if self.enabled and self.webhook_url and self.webhook_url.strip():
            _validate_http_url(self.webhook_url)

    def notify(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Send JSON *payload* when enabled; strictly no-op when disabled or URL empty."""
        if not self.enabled or not self.webhook_url or not self.webhook_url.strip():
            return {"sent": False, "reason": "disabled"}

        target_url = _validate_http_url(self.webhook_url)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            target_url,
            data=body,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout_sec) as response:
                status_code = int(getattr(response, "status", 200))
                return {"sent": True, "status_code": status_code, "reason": "ok"}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"sent": False, "reason": str(exc)}

    # Alias for convenience
    send = notify
