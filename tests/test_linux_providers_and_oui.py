"""Automated tests for passive Linux iw/tshark parsers, 6 GHz/OWE normalization, and IEEE OUI importer."""

from __future__ import annotations

from pathlib import Path

from application.container import ServiceContainer
from utils.oui_lookup import OUILookup
from wireless.linux_passive import parse_iw_station_dump, parse_tshark_passive_summary
from wireless.normalizer import WirelessDataNormalizer


def test_parse_iw_station_dump():
    sample = """
Station 3c:22:fb:11:22:33 (on wlan0)
\tinactive time:\t120 ms
\trx bytes:\t184320
\trx packets:\t412
\tsignal:\t\t-51 [-52, -55] dBm
\tsignal avg:\t-52 dBm
Station b8:27:eb:aa:bb:cc (on wlan0)
\tsignal:\t\t-68 dBm
"""
    devices = parse_iw_station_dump(sample)
    assert len(devices) == 2
    assert devices[0].mac_address == "3C:22:FB:11:22:33"
    assert devices[0].vendor == "Apple, Inc."
    assert devices[0].signal_dbm == -51
    assert devices[1].vendor == "Raspberry Pi Foundation"
    assert devices[1].signal_dbm == -68


def test_parse_tshark_passive_summary_and_mgmt_ratio_indicator():
    lines = [
        "3c:22:fb:11:22:33\t00:1a:2b:10:20:01\t-49\t128\tTLSv1.3",
        "f4:f5:d8:44:55:66\t00:1a:2b:10:20:01\t-60\t96\tDNS",
    ]
    # Add 20 802.11 management frames to trigger elevated management ratio indicator
    for i in range(20):
        lines.append(f"b8:27:eb:00:00:{i:02x}\t00:1a:2b:10:20:01\t-65\t84\t802.11")

    devices, snap = parse_tshark_passive_summary("\n".join(lines))
    assert len(devices) >= 3
    assert snap.total_packets == 22
    assert snap.total_bytes == 128 + 96 + (20 * 84)
    assert snap.protocol_distribution["802.11"] == 20
    assert snap.management_frame_ratio > 0.35
    assert len(snap.suspicious_indicators) >= 1


def test_wifi6e_and_owe_normalization():
    norm = WirelessDataNormalizer()
    ap_6e = norm.normalize_ap(
        ssid="Corp-6E",
        bssid="00:1A:2B:AA:BB:CC",
        frequency_mhz=6175,
        signal_dbm=-48,
        raw_security="WPA3 802.1X",
    )
    assert ap_6e.band == "6 GHz"
    assert ap_6e.security_protocol == "WPA3-Enterprise"

    ap_owe = norm.normalize_ap(
        ssid="Guest-OWE",
        bssid="F0:9F:C2:11:22:33",
        channel=11,
        signal_dbm=-60,
        raw_security="OWE",
    )
    assert ap_owe.security_protocol == "OWE"
    assert "Opportunistic" in ap_owe.encryption_type


def test_ieee_oui_csv_and_txt_import_and_container_persistence(tmp_path: Path):
    csv_file = tmp_path / "oui.csv"
    csv_file.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        'MA-L,AABBCC,"Acme Wireless Corp","123 Lab Way"\n'
        'MA-L,112233,"Beta Networking Ltd","456 Audit Ave"\n',
        encoding="utf-8",
    )

    txt_file = tmp_path / "oui.txt"
    txt_file.write_text(
        "OUI/MA-L                                                    Organization\n"
        "DD-EE-FF   (hex)\t\tGamma Radio Systems\n",
        encoding="utf-8",
    )

    oui = OUILookup()
    assert oui.load_oui_file(csv_file) == 2
    assert oui.lookup("AA:BB:CC:01:02:03") == "Acme Wireless Corp"
    assert oui.lookup("11:22:33:44:55:66") == "Beta Networking Ltd"

    assert oui.load_oui_file(txt_file) == 1
    assert oui.lookup("DD:EE:FF:00:11:22") == "Gamma Radio Systems"

    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    try:
        loaded = container.import_oui_database(csv_file)
        assert loaded == 2
        assert container.oui_lookup.lookup("AA:BB:CC:99:88:77") == "Acme Wireless Corp"
        assert container.settings_repo.get("custom_oui_file_path") == str(csv_file)
    finally:
        container.shutdown()
