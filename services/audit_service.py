"""Audit session management, approved AP baseline, and dashboard KPI aggregation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from models.entities import (
    AccessPoint,
    ActivityLog,
    ApprovedAccessPoint,
    AuditSession,
    SecurityAlert,
)
from repositories import (
    AccessPointRepository,
    ActivityLogRepository,
    ApprovedAccessPointRepository,
    AuditSessionRepository,
    SecurityAlertRepository,
    SecurityFindingRepository,
    SettingsRepository,
    UserRepository,
    WirelessDeviceRepository,
    WirelessNetworkRepository,
)
from security.authorization import AuthorizationGuard
from utils.logging_config import get_logger

logger = get_logger("services.audit")


@dataclass
class DashboardMetrics:
    """Real-time KPI metrics for the cybersecurity dashboard."""

    total_networks: int = 0
    unique_access_points: int = 0
    wpa2_networks: int = 0
    wpa3_networks: int = 0
    open_networks: int = 0
    suspicious_aps: int = 0
    wireless_devices: int = 0
    security_alerts: int = 0
    overall_risk_score: float = 0.0
    channel_distribution: Dict[int, int] = field(default_factory=dict)
    protocol_distribution: Dict[str, int] = field(default_factory=dict)
    recent_activities: List[ActivityLog] = field(default_factory=list)


class AuditService:
    """Coordinates authorized audit sessions, approved AP inventory, and dashboard KPIs."""

    def __init__(
        self,
        user_repo: UserRepository,
        session_repo: AuditSessionRepository,
        network_repo: WirelessNetworkRepository,
        ap_repo: AccessPointRepository,
        approved_ap_repo: ApprovedAccessPointRepository,
        device_repo: WirelessDeviceRepository,
        finding_repo: SecurityFindingRepository,
        alert_repo: SecurityAlertRepository,
        settings_repo: SettingsRepository,
        log_repo: ActivityLogRepository,
    ) -> None:
        self._user_repo = user_repo
        self._session_repo = session_repo
        self._network_repo = network_repo
        self._ap_repo = ap_repo
        self._approved_ap_repo = approved_ap_repo
        self._device_repo = device_repo
        self._finding_repo = finding_repo
        self._alert_repo = alert_repo
        self._settings_repo = settings_repo
        self._log_repo = log_repo

    def start_authorized_session(
        self,
        title: str,
        auditor_name: str,
        organization: str,
        authorization_reference: str,
        scope_description: str,
        interface_name: str,
        mode: str,
        confirmed_passive_only: bool,
    ) -> AuditSession:
        """Validate explicit authorization and create a persisted audit session."""
        record = AuthorizationGuard.validate(
            auditor_name=auditor_name,
            organization=organization,
            authorization_reference=authorization_reference,
            scope_description=scope_description,
            confirmed_passive_only=confirmed_passive_only,
        )
        user = self._user_repo.get_default_user()
        self._settings_repo.set("default_auditor_name", record.auditor_name, "str", "audit")
        self._settings_repo.set("default_organization", record.organization, "str", "audit")

        session_obj = self._session_repo.create(
            title=title,
            authorization_reference=record.authorization_reference,
            scope_description=record.scope_description,
            interface_name=interface_name or "mock-wlan0",
            mode=mode or "mock",
            user_id=user.id,
            authorization_confirmed=True,
        )
        self._log_repo.log(
            action="SESSION_AUTHORIZED",
            module="authorization",
            message=(
                f"Authorized passive audit '{session_obj.title}' started by "
                f"{record.auditor_name} (Ref: {record.authorization_reference}, Mode: {mode})"
            ),
            user_id=user.id,
            audit_session_id=session_obj.id,
        )
        logger.info("Started authorized audit session #%s (%s)", session_obj.id, session_obj.title)
        return session_obj

    def seed_sample_approved_aps_if_empty(self) -> List[ApprovedAccessPoint]:
        """Seed baseline approved corporate APs for demo/lab readiness if inventory is empty."""
        existing = self._approved_ap_repo.list_active()
        if existing:
            return existing
        samples = [
            ("MDesigns-Corp", "00:1A:2B:10:20:01", "WPA3", 36, "Cisco Systems", "HQ Floor 1"),
            ("MDesigns-Corp", "00:1A:2B:10:20:02", "WPA2/WPA3", 44, "Cisco Systems", "HQ Floor 2"),
            ("MDesigns-Staff", "D8:C7:C8:30:40:01", "WPA2-Enterprise", 6, "Aruba Networks (HPE)", "Lab Wing"),
            ("MDesigns-Guest", "F0:9F:C2:50:60:01", "WPA2", 11, "Ubiquiti Networks", "Lobby"),
        ]
        created: List[ApprovedAccessPoint] = []
        for ssid, bssid, sec, chan, vendor, loc in samples:
            created.append(
                self._approved_ap_repo.add_or_update(
                    ssid=ssid,
                    bssid=bssid,
                    expected_security=sec,
                    expected_channel=chan,
                    expected_vendor=vendor,
                    location_label=loc,
                    notes="Authorized M Designs baseline access point",
                )
            )
        return created

    def get_dashboard_metrics(self, audit_session_id: Optional[int]) -> DashboardMetrics:
        """Compute live KPI counters and chart distributions for the dashboard."""
        recent_logs = self._log_repo.list_recent(limit=15)
        if audit_session_id is None:
            return DashboardMetrics(recent_activities=recent_logs)

        networks = self._network_repo.list_by_session(audit_session_id)
        aps: List[AccessPoint] = self._ap_repo.list_by_session(audit_session_id)
        devices = self._device_repo.list_by_session(audit_session_id)
        alerts: List[SecurityAlert] = self._alert_repo.list_by_session(audit_session_id)
        findings = self._finding_repo.list_by_session(audit_session_id)

        wpa2 = sum(1 for ap in aps if "WPA2" in ap.security_protocol.upper())
        wpa3 = sum(1 for ap in aps if "WPA3" in ap.security_protocol.upper())
        open_nets = sum(1 for ap in aps if ap.security_protocol.upper() == "OPEN")
        suspicious = sum(1 for ap in aps if ap.is_rogue_flagged)
        open_alerts = sum(1 for a in alerts if a.status == "open")

        non_info_scores = [f.risk_score for f in findings if f.severity != "Info"]
        if non_info_scores:
            overall_risk = round(
                min(100.0, (sum(non_info_scores) / len(non_info_scores)) * 0.6 + max(non_info_scores) * 0.4),
                1,
            )
        else:
            overall_risk = 5.0 if findings else 0.0

        chan_dist = dict(sorted(Counter(ap.channel for ap in aps if ap.channel > 0).items()))
        proto_dist = dict(Counter(ap.security_protocol for ap in aps))

        return DashboardMetrics(
            total_networks=len(networks),
            unique_access_points=len(aps),
            wpa2_networks=wpa2,
            wpa3_networks=wpa3,
            open_networks=open_nets,
            suspicious_aps=suspicious,
            wireless_devices=len(devices),
            security_alerts=open_alerts,
            overall_risk_score=overall_risk,
            channel_distribution=chan_dist,
            protocol_distribution=proto_dist,
            recent_activities=recent_logs,
        )
