"""Automated tests for defensive Rogue Access Point Detection."""

from __future__ import annotations

from models.entities import AccessPoint, ApprovedAccessPoint
from security.rogue_detector import RogueAPDetector


def _make_ap(ap_id: int, ssid: str, bssid: str, proto: str, signal: int = -50, ch: int = 6) -> AccessPoint:
    return AccessPoint(
        id=ap_id,
        network_id=1,
        audit_session_id=1,
        bssid=bssid,
        ssid=ssid,
        vendor="TestVendor",
        channel=ch,
        frequency_mhz=2437,
        signal_dbm=signal,
        signal_quality=80,
        encryption_type="AES-CCMP" if proto != "OPEN" else "None",
        security_protocol=proto,
        wps_observable=False,
        is_rogue_flagged=False,
    )


def test_detects_unexpected_bssid_and_duplicate_ssid_downgrade():
    approved = [
        ApprovedAccessPoint(
            id=1,
            ssid="CorpWiFi",
            bssid="00:1A:2B:10:20:01",
            expected_security="WPA3",
            expected_channel=36,
            expected_vendor="Cisco Systems",
            is_active=True,
        )
    ]
    observed = [
        _make_ap(1, "CorpWiFi", "00:1A:2B:10:20:01", "WPA3", signal=-48),
        _make_ap(2, "CorpWiFi", "DE:AD:B0:99:88:77", "OPEN", signal=-35),
    ]
    detector = RogueAPDetector(rssi_anomaly_threshold_dbm=20)
    alerts = detector.analyze(observed, approved)

    types = {a.alert_type for a in alerts}
    assert "unexpected_bssid" in types
    assert "duplicate_ssid_downgrade" in types
    assert any(a.severity == "Critical" for a in alerts)


def test_detects_encryption_downgrade_on_approved_bssid():
    approved = [
        ApprovedAccessPoint(
            id=1,
            ssid="CorpWiFi",
            bssid="00:1A:2B:10:20:01",
            expected_security="WPA3",
            expected_channel=36,
            is_active=True,
        )
    ]
    observed = [_make_ap(1, "CorpWiFi", "00:1A:2B:10:20:01", "WPA2", signal=-50)]
    detector = RogueAPDetector()
    alerts = detector.analyze(observed, approved)

    assert any(a.alert_type == "encryption_downgrade" and a.severity == "High" for a in alerts)


def test_detects_suspicious_rssi_jump():
    observed = [_make_ap(1, "LabNet", "18:D6:C7:11:22:33", "WPA2", signal=-32)]
    detector = RogueAPDetector(rssi_anomaly_threshold_dbm=25)
    alerts = detector.analyze(observed, [], previous_signals={1: -65})

    assert any(a.alert_type == "signal_anomaly" and a.severity == "Medium" for a in alerts)
