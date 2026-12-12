"""Defensive SOC / SIEM Alert Integration Service (CEF, JSON, and Outbound Webhooks)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

from models.base import utc_now
from models.entities import SecurityAlert
from repositories import ActivityLogRepository, SecurityAlertRepository
from utils.logging_config import get_logger

logger = get_logger("services.soc_alert")

_CEF_SEVERITY_MAP: Dict[str, int] = {
    "Critical": 10,
    "High": 8,
    "Medium": 5,
    "Low": 3,
    "Info": 1,
}


class SOCAlertService:
    """Exports defensive wireless alerts to SIEM formats (CEF, JSON) and outbound webhooks."""

    def __init__(
        self,
        alert_repo: SecurityAlertRepository,
        log_repo: ActivityLogRepository,
    ) -> None:
        self._alert_repo = alert_repo
        self._log_repo = log_repo

    @staticmethod
    def _escape_cef(value: str) -> str:
        return (value or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")

    def format_cef(self, alert: SecurityAlert) -> str:
        """Format a SecurityAlert as an ArcSight Common Event Format (CEF) syslog line."""
        sev = _CEF_SEVERITY_MAP.get(alert.severity, 5)
        sig_id = self._escape_cef(alert.alert_type)
        name = self._escape_cef(alert.title)
        msg = (alert.details or "").replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")
        ts = alert.detected_at.isoformat() if alert.detected_at else utc_now().isoformat()
        return (
            f"CEF:0|M Designs|M WiFi Security Lab|1.4|{sig_id}|{name}|{sev}|"
            f"cat=WirelessSecurity act=PassiveAlert status={alert.status} "
            f"rt={ts} msg={msg}"
        )

    def export_alerts_cef(self, audit_session_id: int, output_path: Path) -> Path:
        """Export session security alerts to a SIEM-ready CEF log file."""
        alerts: List[SecurityAlert] = self._alert_repo.list_by_session(audit_session_id)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [self.format_cef(a) for a in alerts]
        output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        self._log_repo.log(
            action="SIEM_CEF_EXPORTED",
            module="soc_integration",
            message=f"Exported {len(alerts)} defensive alert(s) to CEF: {output_path}",
            audit_session_id=audit_session_id,
        )
        return output_path

    def export_alerts_json(self, audit_session_id: int, output_path: Path) -> Path:
        """Export structured JSON defensive alert feed for Blue Team / SIEM pipelines."""
        alerts: List[SecurityAlert] = self._alert_repo.list_by_session(audit_session_id)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "source": "M WiFi Security Lab",
            "vendor": "M Designs",
            "version": "1.4",
            "audit_session_id": audit_session_id,
            "exported_at_utc": utc_now().isoformat(),
            "alert_count": len(alerts),
            "alerts": [
                {
                    "id": a.id,
                    "alert_type": a.alert_type,
                    "severity": a.severity,
                    "status": a.status,
                    "title": a.title,
                    "details": a.details,
                    "detected_at_utc": a.detected_at.isoformat() if a.detected_at else None,
                    "cef": self.format_cef(a),
                }
                for a in alerts
            ],
        }
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self._log_repo.log(
            action="SIEM_JSON_EXPORTED",
            module="soc_integration",
            message=f"Exported {len(alerts)} defensive alert(s) to JSON: {output_path}",
            audit_session_id=audit_session_id,
        )
        return output_path

    @staticmethod
    def validate_webhook_url(url: str) -> bool:
        """Accept strictly http:// or https:// webhook endpoints."""
        parsed = urllib.parse.urlparse((url or "").strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)

    def build_webhook_payload(self, alert: SecurityAlert) -> Dict[str, Any]:
        """Build a Slack/Discord/Teams/Generic JSON webhook payload."""
        text = (
            f"[M WiFi Security Lab] [{alert.severity.upper()}] {alert.title}\n"
            f"Type: {alert.alert_type} | Details: {alert.details}"
        )
        return {
            "text": text,
            "content": text,
            "source": "M WiFi Security Lab (Powered by M Designs)",
            "severity": alert.severity,
            "alert_type": alert.alert_type,
            "title": alert.title,
            "details": alert.details,
            "detected_at_utc": alert.detected_at.isoformat() if alert.detected_at else utc_now().isoformat(),
        }

    def send_webhook_alert(self, webhook_url: str, alert: SecurityAlert) -> Tuple[bool, str]:
        """Send an outbound JSON webhook notification with strict validation and timeout."""
        if not self.validate_webhook_url(webhook_url):
            return False, "Invalid webhook URL (must start with http:// or https://)."

        body = json.dumps(self.build_webhook_payload(alert)).encode("utf-8")
        req = urllib.request.Request(
            webhook_url.strip(),
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "MWiFiSecurityLab/1.4"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                ok = 200 <= resp.status < 300
                return ok, f"HTTP {resp.status}"
        except (urllib.error.URLError, OSError) as exc:
            logger.warning("Webhook delivery failed: %s", exc)
            return False, str(exc)
