"""Passive wireless device monitoring and aggregate network traffic analytics service."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

from models.entities import AccessPoint, NetworkObservation, WirelessDevice
from repositories import (
    AccessPointRepository,
    ActivityLogRepository,
    NetworkObservationRepository,
    SettingsRepository,
    WirelessDeviceRepository,
)


@dataclass
class TrafficAnalyticsSummary:
    """Aggregate passive traffic statistics (zero payloads or secrets)."""

    total_packets: int = 0
    total_bytes: int = 0
    protocol_totals: Dict[str, int] = field(default_factory=dict)
    volume_series_packets: List[int] = field(default_factory=list)
    volume_series_bytes: List[int] = field(default_factory=list)
    suspicious_indicators: List[str] = field(default_factory=list)


class DeviceTrafficService:
    """Provides passive device monitoring, privacy retention, and aggregate traffic analytics."""

    def __init__(
        self,
        device_repo: WirelessDeviceRepository,
        ap_repo: AccessPointRepository,
        obs_repo: NetworkObservationRepository,
        settings_repo: SettingsRepository,
        log_repo: ActivityLogRepository,
    ) -> None:
        self._device_repo = device_repo
        self._ap_repo = ap_repo
        self._obs_repo = obs_repo
        self._settings_repo = settings_repo
        self._log_repo = log_repo

    def list_devices_with_network(self, audit_session_id: int) -> List[Dict[str, str]]:
        """Return observed wireless devices enriched with associated SSID/BSSID when observable."""
        devices: List[WirelessDevice] = self._device_repo.list_by_session(audit_session_id)
        aps: List[AccessPoint] = self._ap_repo.list_by_session(audit_session_id)
        ap_map = {ap.id: ap for ap in aps}

        rows: List[Dict[str, str]] = []
        for dev in devices:
            assoc_ap = ap_map.get(dev.associated_ap_id) if dev.associated_ap_id else None
            rows.append(
                {
                    "device_identifier": dev.device_identifier,
                    "vendor": dev.vendor,
                    "device_type": dev.device_type,
                    "signal_dbm": str(dev.signal_dbm),
                    "associated_network": f"{assoc_ap.ssid} ({assoc_ap.bssid})" if assoc_ap else "Unassociated / Unknown",
                    "first_seen": dev.first_seen_at.strftime("%Y-%m-%d %H:%M:%S UTC") if dev.first_seen_at else "",
                    "last_seen": dev.last_seen_at.strftime("%Y-%m-%d %H:%M:%S UTC") if dev.last_seen_at else "",
                    "retention_expires": (
                        dev.retention_expires_at.strftime("%Y-%m-%d")
                        if dev.retention_expires_at
                        else "N/A"
                    ),
                }
            )
        return rows

    def purge_expired_devices(self) -> int:
        """Enforce privacy retention policy by deleting expired device records."""
        removed = self._device_repo.purge_expired()
        if removed > 0:
            self._log_repo.log(
                action="DEVICE_RETENTION_PURGE",
                module="device_monitor",
                message=f"Purged {removed} expired wireless device record(s) per retention policy.",
            )
        return removed

    def get_traffic_analytics(self, audit_session_id: int) -> TrafficAnalyticsSummary:
        """Aggregate passive packet/byte counters and protocol distribution."""
        observations: List[NetworkObservation] = self._obs_repo.list_by_session(
            audit_session_id, limit=100
        )
        # Filter to aggregate traffic snapshots (channel == 0)
        traffic_obs = [o for o in observations if o.channel == 0]
        if not traffic_obs:
            return TrafficAnalyticsSummary()

        total_pkts = 0
        total_bytes = 0
        proto_totals: Dict[str, int] = {}
        pkt_series: List[int] = []
        byte_series: List[int] = []
        indicators: List[str] = []

        for obs in traffic_obs:
            total_pkts += obs.packet_count
            total_bytes += obs.byte_count
            pkt_series.append(obs.packet_count)
            byte_series.append(obs.byte_count)
            try:
                parsed = json.loads(obs.protocol_summary_json or "{}")
            except json.JSONDecodeError:
                parsed = {}
            for proto, count in parsed.items():
                proto_totals[proto] = proto_totals.get(proto, 0) + int(count)

        mgmt_count = proto_totals.get("802.11-Mgmt", 0)
        if total_pkts > 0 and (mgmt_count / total_pkts) > 0.25:
            indicators.append(
                f"High 802.11 management frame proportion ({mgmt_count / total_pkts * 100:.1f}%) observed."
            )
        if pkt_series and max(pkt_series) > 1800:
            indicators.append(
                f"Traffic volume spike detected ({max(pkt_series)} packets in a single window)."
            )

        return TrafficAnalyticsSummary(
            total_packets=total_pkts,
            total_bytes=total_bytes,
            protocol_totals=proto_totals,
            volume_series_packets=pkt_series,
            volume_series_bytes=byte_series,
            suspicious_indicators=indicators,
        )

    def export_traffic_report_csv(self, audit_session_id: int, output_path: Path) -> Path:
        """Export aggregate passive traffic monitoring summary to CSV."""
        summary = self.get_traffic_analytics(audit_session_id)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["Metric", "Value"])
            writer.writerow(["Total Observed Packets", summary.total_packets])
            writer.writerow(["Total Observed Bytes", summary.total_bytes])
            writer.writerow([])
            writer.writerow(["Protocol", "Packet Count"])
            for proto, count in sorted(summary.protocol_totals.items()):
                writer.writerow([proto, count])
            writer.writerow([])
            writer.writerow(["Suspicious Traffic Indicators"])
            for ind in summary.suspicious_indicators or ["None observed"]:
                writer.writerow([ind])
        return output_path
