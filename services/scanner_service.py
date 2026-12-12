"""Passive wireless scanner orchestration service."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

from models.entities import AccessPoint, SecurityAlert, WirelessDevice
from repositories import (
    AccessPointRepository,
    ActivityLogRepository,
    ApprovedAccessPointRepository,
    AuditSessionRepository,
    NetworkObservationRepository,
    SecurityAlertRepository,
    SecurityFindingRepository,
    SettingsRepository,
    WirelessDeviceRepository,
    WirelessNetworkRepository,
)
from security.authorization import AuthorizationError
from security.risk_assessor import AssessmentSummary, WirelessRiskAssessor
from security.rogue_detector import RogueAPDetector
from utils.logging_config import get_logger
from utils.validators import normalize_bssid, pseudonymize_mac
from wireless.providers import BaseWirelessProvider
from wireless.schemas import TrafficSnapshot

logger = get_logger("services.scanner")


@dataclass
class ScanCycleResult:
    """Result returned by a single passive scan & analysis cycle."""

    access_points: List[AccessPoint]
    devices: List[WirelessDevice]
    alerts: List[SecurityAlert]
    assessment: AssessmentSummary
    traffic_snapshot: TrafficSnapshot


class ScannerService:
    """Executes passive discovery, persists observations, and runs defensive engines."""

    def __init__(
        self,
        provider: BaseWirelessProvider,
        session_repo: AuditSessionRepository,
        network_repo: WirelessNetworkRepository,
        ap_repo: AccessPointRepository,
        approved_ap_repo: ApprovedAccessPointRepository,
        device_repo: WirelessDeviceRepository,
        obs_repo: NetworkObservationRepository,
        finding_repo: SecurityFindingRepository,
        alert_repo: SecurityAlertRepository,
        settings_repo: SettingsRepository,
        log_repo: ActivityLogRepository,
        risk_assessor: WirelessRiskAssessor | None = None,
    ) -> None:
        self._provider = provider
        self._session_repo = session_repo
        self._network_repo = network_repo
        self._ap_repo = ap_repo
        self._approved_ap_repo = approved_ap_repo
        self._device_repo = device_repo
        self._obs_repo = obs_repo
        self._finding_repo = finding_repo
        self._alert_repo = alert_repo
        self._settings_repo = settings_repo
        self._log_repo = log_repo
        self._risk_assessor = risk_assessor or WirelessRiskAssessor()

    @property
    def provider(self) -> BaseWirelessProvider:
        return self._provider

    def set_provider(self, provider: BaseWirelessProvider) -> None:
        self._provider = provider

    def run_passive_scan(self, audit_session_id: int, interface: str = "") -> ScanCycleResult:
        """Run one passive scan cycle for an authorized session."""
        audit_session = self._session_repo.get_by_id(audit_session_id)
        if audit_session is None or not audit_session.authorization_confirmed:
            raise AuthorizationError(
                "Cannot execute passive wireless scan without a confirmed authorized audit session."
            )

        observed_aps = self._provider.scan_access_points(interface)
        bssid_to_ap_id: Dict[str, int] = {}
        previous_signals: Dict[int, int] = {}

        for obs_ap in observed_aps:
            net = self._network_repo.upsert(
                audit_session_id=audit_session_id,
                ssid=obs_ap.ssid,
                is_hidden=obs_ap.is_hidden,
                security_protocol=obs_ap.security_protocol,
                encryption=obs_ap.encryption_type,
                band=obs_ap.band,
            )
            ap = self._ap_repo.upsert(
                audit_session_id=audit_session_id,
                network_id=net.id,
                bssid=obs_ap.bssid,
                ssid=obs_ap.ssid,
                vendor=obs_ap.vendor,
                channel=obs_ap.channel,
                frequency_mhz=obs_ap.frequency_mhz,
                signal_dbm=obs_ap.signal_dbm,
                signal_quality=obs_ap.signal_quality,
                encryption_type=obs_ap.encryption_type,
                security_protocol=obs_ap.security_protocol,
                wps_observable=obs_ap.wps_observable,
            )
            bssid_to_ap_id[normalize_bssid(ap.bssid)] = ap.id

            self._obs_repo.add(
                audit_session_id=audit_session_id,
                access_point_id=ap.id,
                channel=ap.channel,
                signal_dbm=ap.signal_dbm,
                packet_count=1,
                byte_count=256,
            )
            prev_sig = self._obs_repo.get_previous_signal(audit_session_id, ap.id)
            if prev_sig is not None:
                previous_signals[ap.id] = prev_sig

        # Passive device discovery with privacy minimization
        retention_days = int(self._settings_repo.get("device_retention_days", 14) or 14)
        pseudonymize = bool(self._settings_repo.get("pseudonymize_devices", True))
        observed_devices = self._provider.scan_devices(interface)
        for obs_dev in observed_devices:
            dev_id = (
                pseudonymize_mac(obs_dev.mac_address)
                if pseudonymize
                else normalize_bssid(obs_dev.mac_address)
            )
            assoc_ap_id = (
                bssid_to_ap_id.get(normalize_bssid(obs_dev.associated_bssid))
                if obs_dev.associated_bssid
                else None
            )
            self._device_repo.upsert(
                audit_session_id=audit_session_id,
                device_identifier=dev_id,
                vendor=obs_dev.vendor,
                signal_dbm=obs_dev.signal_dbm,
                associated_ap_id=assoc_ap_id,
                device_type=obs_dev.device_type,
                retention_days=retention_days,
            )

        # Aggregate passive traffic snapshot (zero secrets/payloads)
        traffic_snap = self._provider.collect_traffic_snapshot(interface)
        self._obs_repo.add(
            audit_session_id=audit_session_id,
            channel=0,
            signal_dbm=0,
            packet_count=traffic_snap.total_packets,
            byte_count=traffic_snap.total_bytes,
            protocol_summary=traffic_snap.protocol_distribution,
        )

        # Run defensive Rogue AP Detection
        all_aps = self._ap_repo.list_by_session(audit_session_id)
        approved_aps = self._approved_ap_repo.list_active()
        rssi_thresh = int(self._settings_repo.get("rssi_anomaly_threshold_dbm", 25) or 25)
        detector = RogueAPDetector(rssi_anomaly_threshold_dbm=rssi_thresh)
        alert_candidates = detector.analyze(all_aps, approved_aps, previous_signals)

        flagged_ap_ids = {
            c.access_point_id
            for c in alert_candidates
            if c.access_point_id is not None and c.severity in ("Critical", "High")
        }
        for ap in all_aps:
            self._ap_repo.mark_rogue(ap.id, ap.id in flagged_ap_ids)

        for cand in alert_candidates:
            self._alert_repo.create(
                audit_session_id=audit_session_id,
                access_point_id=cand.access_point_id,
                alert_type=cand.alert_type,
                severity=cand.severity,
                title=cand.title,
                details=cand.details,
            )

        # Re-read updated APs and run Passive Security Assessment
        refreshed_aps = self._ap_repo.list_by_session(audit_session_id)
        assessment = self._risk_assessor.assess(audit_session_id, refreshed_aps)
        self._finding_repo.replace_for_session(audit_session_id, assessment.findings)

        all_devices = self._device_repo.list_by_session(audit_session_id)
        all_alerts = self._alert_repo.list_by_session(audit_session_id)

        self._log_repo.log(
            action="PASSIVE_SCAN_COMPLETED",
            module="scanner",
            message=(
                f"Passive scan ({self._provider.provider_name}) observed {len(refreshed_aps)} APs, "
                f"{len(all_devices)} devices, {len(alert_candidates)} rogue indicators, "
                f"risk score {assessment.overall_risk_score}/100."
            ),
            audit_session_id=audit_session_id,
        )
        logger.info("Scan cycle complete for session #%s: %d APs", audit_session_id, len(refreshed_aps))

        return ScanCycleResult(
            access_points=refreshed_aps,
            devices=all_devices,
            alerts=all_alerts,
            assessment=assessment,
            traffic_snapshot=traffic_snap,
        )

    def export_access_points_csv(self, audit_session_id: int, output_path: Path) -> Path:
        """Export discovered access points to CSV."""
        aps = self._ap_repo.list_by_session(audit_session_id)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "SSID",
                    "BSSID",
                    "Vendor",
                    "Channel",
                    "Frequency (MHz)",
                    "Signal (dBm)",
                    "Quality (%)",
                    "Encryption",
                    "Security Protocol",
                    "WPS Observable",
                    "Rogue Flagged",
                    "First Detected (UTC)",
                    "Last Detected (UTC)",
                ]
            )
            for ap in aps:
                writer.writerow(
                    [
                        ap.ssid,
                        ap.bssid,
                        ap.vendor,
                        ap.channel,
                        ap.frequency_mhz,
                        ap.signal_dbm,
                        ap.signal_quality,
                        ap.encryption_type,
                        ap.security_protocol,
                        "Yes" if ap.wps_observable else "No",
                        "Yes" if ap.is_rogue_flagged else "No",
                        ap.first_seen_at.isoformat() if ap.first_seen_at else "",
                        ap.last_seen_at.isoformat() if ap.last_seen_at else "",
                    ]
                )
        return output_path
