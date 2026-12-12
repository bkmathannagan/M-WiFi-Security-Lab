"""Passive Wireless Security Assessment & Risk Scoring Engine.

All findings are explicitly classified as Passive Observations and never claim
unproven exploitability.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import List, Tuple

from models.entities import AccessPoint, SecurityFinding


@dataclass
class AssessmentSummary:
    """Aggregate posture summary for an audit session."""

    overall_risk_score: float
    risk_level: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    findings: List[SecurityFinding]


class WirelessRiskAssessor:
    """Evaluates passive wireless observations and computes structured risk scores."""

    PASSIVE_NOTE = (
        "Evidence is based strictly on passive RF/beacon observation and does not "
        "constitute active exploitation or proof of compromise."
    )

    def assess(
        self, audit_session_id: int, access_points: List[AccessPoint]
    ) -> AssessmentSummary:
        findings: List[SecurityFinding] = []
        channel_counts = Counter(ap.channel for ap in access_points if ap.channel > 0)

        for ap in access_points:
            proto = (ap.security_protocol or "Unknown").upper()

            if proto == "OPEN":
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-OPEN-001",
                        title=f"Open Unencrypted Network: '{ap.ssid}' ({ap.bssid})",
                        category="Open Network Exposure",
                        severity="Critical",
                        score=90.0,
                        explanation=(
                            f"Access point {ap.bssid} broadcasts '{ap.ssid}' without link-layer "
                            f"encryption. Unencrypted frames can be passively observed on channel "
                            f"{ap.channel}. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Enable WPA3-Personal (SAE) or WPA2/WPA3 transition mode with AES-CCMP, "
                            "or enforce Opportunistic Wireless Encryption (OWE) for guest networks."
                        ),
                    )
                )
            elif proto == "WEP":
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-WEP-002",
                        title=f"Deprecated WEP Encryption Observed: '{ap.ssid}' ({ap.bssid})",
                        category="Encryption Configuration",
                        severity="Critical",
                        score=95.0,
                        explanation=(
                            f"Access point {ap.bssid} advertises legacy WEP (RC4) privacy flags. "
                            f"WEP has well-documented cryptographic weaknesses. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Decommission WEP immediately and migrate to WPA3-SAE or WPA2-AES (CCMP)."
                        ),
                    )
                )
            elif proto == "WPA":
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-WPA1-003",
                        title=f"Legacy WPA/TKIP Configuration: '{ap.ssid}' ({ap.bssid})",
                        category="Encryption Configuration",
                        severity="High",
                        score=75.0,
                        explanation=(
                            f"Access point {ap.bssid} advertises legacy WPA (TKIP), which is "
                            f"deprecated by IEEE 802.11 standards. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Disable legacy WPA/TKIP and enforce WPA2-AES (CCMP) or WPA3-SAE."
                        ),
                    )
                )
            elif "TKIP" in (ap.encryption_type or "").upper():
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-TKIP-004",
                        title=f"Mixed TKIP/CCMP Cipher Suite: '{ap.ssid}' ({ap.bssid})",
                        category="Encryption Configuration",
                        severity="Medium",
                        score=55.0,
                        explanation=(
                            f"Access point {ap.bssid} advertises TKIP alongside CCMP, weakening "
                            f"negotiated cipher posture. {self.PASSIVE_NOTE}"
                        ),
                        recommendation="Disable TKIP and configure AES-CCMP / GCMP only.",
                    )
                )

            if ap.wps_observable:
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-WPS-005",
                        title=f"WPS Indicator Observed in Beacon: '{ap.ssid}' ({ap.bssid})",
                        category="WPS Availability",
                        severity="Medium",
                        score=60.0,
                        explanation=(
                            f"Passive beacon inspection observed a Wi-Fi Protected Setup (WPS) "
                            f"information element on {ap.bssid}. WPS PIN implementations have "
                            f"historically increased attack surface. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Disable WPS in access point administration settings unless strictly "
                            "required by managed provisioning workflows."
                        ),
                    )
                )

            if ap.ssid == "<Hidden SSID>" or not ap.ssid:
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-HIDDEN-006",
                        title=f"Hidden SSID Broadcast Observed ({ap.bssid})",
                        category="Network Visibility",
                        severity="Low",
                        score=25.0,
                        explanation=(
                            f"Access point {ap.bssid} suppresses SSID in beacon frames. "
                            "Hidden SSIDs do not provide confidentiality and may cause client "
                            f"devices to actively probe for the network name. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Rely on strong WPA3/WPA2-Enterprise authentication rather than SSID hiding."
                        ),
                    )
                )

            if ap.is_rogue_flagged:
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-ROGUE-007",
                        title=f"Suspicious / Flagged Access Point: '{ap.ssid}' ({ap.bssid})",
                        category="Access Point Risk",
                        severity="High",
                        score=85.0,
                        explanation=(
                            f"Access point {ap.bssid} triggered defensive rogue AP indicators "
                            f"during passive comparison. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Verify physical authorization of this BSSID and update the Approved AP "
                            "Inventory or isolate via authorized wired switch port management."
                        ),
                    )
                )

            if proto in ("WPA3", "WPA2/WPA3") and not ap.wps_observable and not ap.is_rogue_flagged:
                findings.append(
                    self._make_finding(
                        audit_session_id=audit_session_id,
                        ap=ap,
                        code="WLAN-WPA3-INFO",
                        title=f"Modern WPA3 Configuration Observed: '{ap.ssid}' ({ap.bssid})",
                        category="WPA2/WPA3 Configuration",
                        severity="Info",
                        score=5.0,
                        explanation=(
                            f"Access point {ap.bssid} advertises {ap.security_protocol} with "
                            f"{ap.encryption_type}. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Ensure Protected Management Frames (802.11w) remain enabled and "
                            "firmware is kept up to date."
                        ),
                    )
                )

        # Channel congestion findings (3+ APs sharing a 2.4 GHz channel)
        for channel, count in sorted(channel_counts.items()):
            if 1 <= channel <= 14 and count >= 3:
                findings.append(
                    SecurityFinding(
                        audit_session_id=audit_session_id,
                        access_point_id=None,
                        finding_code=f"WLAN-CONGESTION-CH{channel}",
                        title=f"2.4 GHz Channel Congestion on Channel {channel} ({count} APs)",
                        category="Channel Congestion",
                        severity="Low",
                        risk_score=30.0,
                        evidence_type="Passive Observation",
                        explanation=(
                            f"{count} access points were passively observed sharing 2.4 GHz "
                            f"channel {channel}, increasing co-channel interference and airtime "
                            f"contention. {self.PASSIVE_NOTE}"
                        ),
                        recommendation=(
                            "Distribute 2.4 GHz APs across non-overlapping channels (1, 6, 11) "
                            "and steer capable clients to 5 GHz or 6 GHz bands."
                        ),
                    )
                )

        return self._summarize(findings)

    @staticmethod
    def _make_finding(
        audit_session_id: int,
        ap: AccessPoint,
        code: str,
        title: str,
        category: str,
        severity: str,
        score: float,
        explanation: str,
        recommendation: str,
    ) -> SecurityFinding:
        return SecurityFinding(
            audit_session_id=audit_session_id,
            access_point_id=ap.id,
            finding_code=code,
            title=title,
            category=category,
            severity=severity,
            risk_score=score,
            evidence_type="Passive Observation",
            explanation=explanation,
            recommendation=recommendation,
        )

    @staticmethod
    def _summarize(findings: List[SecurityFinding]) -> AssessmentSummary:
        counts = Counter(f.severity for f in findings)
        non_info = [f.risk_score for f in findings if f.severity != "Info"]
        if non_info:
            avg_score = sum(non_info) / len(non_info)
            peak_score = max(non_info)
            overall = round(min(100.0, (avg_score * 0.6) + (peak_score * 0.4)), 1)
        else:
            overall = 5.0 if findings else 0.0

        if overall >= 80:
            level = "Critical"
        elif overall >= 60:
            level = "High"
        elif overall >= 35:
            level = "Medium"
        elif overall > 0:
            level = "Low"
        else:
            level = "Minimal"

        return AssessmentSummary(
            overall_risk_score=overall,
            risk_level=level,
            total_findings=len(findings),
            critical_count=counts.get("Critical", 0),
            high_count=counts.get("High", 0),
            medium_count=counts.get("Medium", 0),
            low_count=counts.get("Low", 0),
            info_count=counts.get("Info", 0),
            findings=findings,
        )
