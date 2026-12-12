"""Defensive Rogue Access Point Detection Engine.

Strictly passive analysis — never disconnects or disrupts any wireless device.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional

from models.entities import AccessPoint, ApprovedAccessPoint
from utils.validators import normalize_bssid

SECURITY_RANK: Dict[str, int] = {
    "OPEN": 0,
    "WEP": 1,
    "WPA": 2,
    "WPA2": 3,
    "WPA2-Enterprise": 4,
    "WPA2/WPA3": 4,
    "WPA3": 5,
}


@dataclass
class RogueAPAlertCandidate:
    """Defensive alert produced by passive rogue AP analysis."""

    access_point_id: Optional[int]
    bssid: str
    ssid: str
    alert_type: str
    severity: str
    title: str
    details: str


class RogueAPDetector:
    """Detects suspicious and unauthorized access points from passive observations."""

    def __init__(self, rssi_anomaly_threshold_dbm: int = 25) -> None:
        self._rssi_threshold = max(10, int(rssi_anomaly_threshold_dbm))

    def analyze(
        self,
        observed_aps: List[AccessPoint],
        approved_aps: List[ApprovedAccessPoint],
        previous_signals: Optional[Dict[int, int]] = None,
    ) -> List[RogueAPAlertCandidate]:
        """Evaluate observed APs against approved inventory and peer consistency."""
        alerts: List[RogueAPAlertCandidate] = []
        prev_map = previous_signals or {}

        approved_by_bssid: Dict[str, ApprovedAccessPoint] = {
            normalize_bssid(a.bssid): a for a in approved_aps if a.is_active
        }
        approved_by_ssid: Dict[str, List[ApprovedAccessPoint]] = defaultdict(list)
        for a in approved_aps:
            if a.is_active:
                approved_by_ssid[a.ssid].append(a)

        observed_by_ssid: Dict[str, List[AccessPoint]] = defaultdict(list)
        for ap in observed_aps:
            if ap.ssid and ap.ssid != "<Hidden SSID>":
                observed_by_ssid[ap.ssid].append(ap)

        # 1. Compare each observed AP against approved inventory
        for ap in observed_aps:
            bssid = normalize_bssid(ap.bssid)
            approved_match = approved_by_bssid.get(bssid)

            if ap.ssid in approved_by_ssid and approved_match is None:
                alerts.append(
                    RogueAPAlertCandidate(
                        access_point_id=ap.id,
                        bssid=bssid,
                        ssid=ap.ssid,
                        alert_type="unexpected_bssid",
                        severity="Critical",
                        title=f"Unexpected BSSID broadcasting approved SSID '{ap.ssid}'",
                        details=(
                            f"BSSID {bssid} (vendor: {ap.vendor}, channel {ap.channel}, "
                            f"security: {ap.security_protocol}) is advertising approved SSID "
                            f"'{ap.ssid}' but is not in the Approved AP Inventory. "
                            "Passive observation only — verify physically before taking action."
                        ),
                    )
                )

            if approved_match is not None:
                expected_rank = SECURITY_RANK.get(approved_match.expected_security, 3)
                actual_rank = SECURITY_RANK.get(ap.security_protocol, 0)
                if actual_rank < expected_rank:
                    alerts.append(
                        RogueAPAlertCandidate(
                            access_point_id=ap.id,
                            bssid=bssid,
                            ssid=ap.ssid,
                            alert_type="encryption_downgrade",
                            severity="High",
                            title=f"Encryption downgrade on '{ap.ssid}' ({bssid})",
                            details=(
                                f"Approved AP {bssid} is expected to use "
                                f"{approved_match.expected_security}, but passively observed "
                                f"security protocol is {ap.security_protocol}."
                            ),
                        )
                    )
            elif approved_aps and ap.ssid not in approved_by_ssid:
                alerts.append(
                    RogueAPAlertCandidate(
                        access_point_id=ap.id,
                        bssid=bssid,
                        ssid=ap.ssid,
                        alert_type="unauthorized_ap",
                        severity="Low",
                        title=f"Unlisted access point '{ap.ssid}' ({bssid})",
                        details=(
                            f"Access point {bssid} (SSID: '{ap.ssid}', vendor: {ap.vendor}) "
                            "is not present in the Approved AP Inventory. Confirm whether it "
                            "is a neighboring network or an unauthorized device."
                        ),
                    )
                )

            # 2. Suspicious signal strength jump check
            if ap.id in prev_map and prev_map[ap.id] is not None:
                delta = abs(ap.signal_dbm - prev_map[ap.id])
                if delta >= self._rssi_threshold:
                    alerts.append(
                        RogueAPAlertCandidate(
                            access_point_id=ap.id,
                            bssid=bssid,
                            ssid=ap.ssid,
                            alert_type="signal_anomaly",
                            severity="Medium",
                            title=f"Suspicious RSSI change on '{ap.ssid}' ({bssid})",
                            details=(
                                f"Signal strength shifted by {delta} dBm "
                                f"(from {prev_map[ap.id]} dBm to {ap.signal_dbm} dBm), "
                                f"exceeding threshold of {self._rssi_threshold} dBm."
                            ),
                        )
                    )

        # 3. Duplicate SSID consistency checks (encryption mismatch across same SSID)
        for ssid, aps in observed_by_ssid.items():
            if len(aps) < 2:
                continue
            ranks = {SECURITY_RANK.get(a.security_protocol, 0) for a in aps}
            if len(ranks) > 1:
                strongest_rank = max(ranks)
                for ap in aps:
                    if SECURITY_RANK.get(ap.security_protocol, 0) < strongest_rank:
                        alerts.append(
                            RogueAPAlertCandidate(
                                access_point_id=ap.id,
                                bssid=normalize_bssid(ap.bssid),
                                ssid=ssid,
                                alert_type="duplicate_ssid_downgrade",
                                severity="Critical",
                                title=f"Potential Evil Twin / security mismatch on '{ssid}'",
                                details=(
                                    f"Multiple BSSIDs advertise SSID '{ssid}' with inconsistent "
                                    f"security protocols. BSSID {ap.bssid} uses weaker "
                                    f"{ap.security_protocol} (signal {ap.signal_dbm} dBm) compared "
                                    "to peer BSSIDs on the same SSID."
                                ),
                            )
                        )

        return alerts
