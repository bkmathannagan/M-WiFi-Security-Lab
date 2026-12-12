"""Automated tests for passive Wireless Security Assessment and Risk Scoring."""

from __future__ import annotations

from models.entities import AccessPoint
from security.risk_assessor import WirelessRiskAssessor


def _ap(ap_id: int, ssid: str, bssid: str, proto: str, enc: str = "AES-CCMP", ch: int = 6, wps: bool = False, rogue: bool = False):
    return AccessPoint(
        id=ap_id,
        network_id=1,
        audit_session_id=1,
        bssid=bssid,
        ssid=ssid,
        vendor="TestVendor",
        channel=ch,
        frequency_mhz=2437,
        signal_dbm=-55,
        signal_quality=80,
        encryption_type=enc,
        security_protocol=proto,
        wps_observable=wps,
        is_rogue_flagged=rogue,
    )


def test_risk_assessor_scores_weak_and_congested_networks():
    aps = [
        _ap(1, "OpenCafe", "11:22:33:44:55:01", "OPEN", "None", ch=6),
        _ap(2, "OldWEP", "11:22:33:44:55:02", "WEP", "WEP-RC4", ch=6),
        _ap(3, "PrinterWPS", "11:22:33:44:55:03", "WPA2", "AES-CCMP", ch=6, wps=True),
        _ap(4, "<Hidden SSID>", "11:22:33:44:55:04", "WPA3", "AES-GCMP", ch=36),
    ]
    assessor = WirelessRiskAssessor()
    summary = assessor.assess(audit_session_id=1, access_points=aps)

    assert summary.overall_risk_score >= 60.0
    assert summary.critical_count >= 2
    assert summary.medium_count >= 1
    codes = {f.finding_code for f in summary.findings}
    assert "WLAN-OPEN-001" in codes
    assert "WLAN-WEP-002" in codes
    assert "WLAN-WPS-005" in codes
    assert "WLAN-CONGESTION-CH6" in codes
    # Verify passive observation honesty guarantee on every finding
    for finding in summary.findings:
        assert finding.evidence_type == "Passive Observation"
        assert "passive" in finding.explanation.lower()


def test_risk_assessor_low_risk_for_clean_wpa3_only():
    aps = [_ap(1, "SecureCorp", "00:1A:2B:10:20:01", "WPA3", "AES-GCMP", ch=36)]
    summary = WirelessRiskAssessor().assess(1, aps)
    assert summary.overall_risk_score <= 10.0
    assert summary.risk_level in ("Low", "Minimal")
