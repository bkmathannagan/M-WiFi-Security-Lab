"""Automated tests for wireless output parsing, normalization, and mock provider."""

from __future__ import annotations

from utils.oui_lookup import OUILookup
from utils.validators import (
    channel_to_frequency_mhz,
    dbm_to_quality,
    frequency_mhz_to_channel,
    frequency_to_band,
    is_valid_mac,
    normalize_bssid,
    pseudonymize_mac,
    quality_to_dbm,
)
from wireless.normalizer import WirelessDataNormalizer
from wireless.providers import MockWirelessProvider, create_provider


def test_mac_and_rf_validators():
    assert normalize_bssid("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert is_valid_mac("AA:BB:CC:DD:EE:FF") is True
    assert is_valid_mac("not-a-mac") is False
    assert pseudonymize_mac("AA:BB:CC:DD:EE:FF").startswith("DEV-")

    assert channel_to_frequency_mhz(6) == 2437
    assert channel_to_frequency_mhz(36) == 5180
    assert frequency_mhz_to_channel(2437) == 6
    assert frequency_mhz_to_channel(5180) == 36
    assert frequency_to_band(2437) == "2.4 GHz"
    assert frequency_to_band(5180) == "5 GHz"
    assert frequency_to_band(5975) == "6 GHz"
    assert quality_to_dbm(100) == -35
    assert dbm_to_quality(-70) == 60


def test_oui_lookup():
    oui = OUILookup()
    assert oui.lookup("00:1A:2B:11:22:33") == "Cisco Systems"
    assert oui.lookup("B8:27:EB:AA:BB:CC") == "Raspberry Pi Foundation"
    assert "Locally Administered" in oui.lookup("A6:11:22:33:44:55")


def test_nmcli_output_parsing():
    sample_nmcli = (
        r"00\:1A\:2B\:10\:20\:01:MDesigns-Corp:36:5180 MHz:92:WPA3" + "\n"
        r"18\:D6\:C7\:11\:22\:33:Coffee\:Free:1:2412 MHz:60:--" + "\n"
        r"3C\:D9\:2B\:44\:55\:66::6:2437 MHz:54:WPA2 WPS" + "\n"
    )
    normalizer = WirelessDataNormalizer()
    aps = normalizer.parse_nmcli_output(sample_nmcli)

    assert len(aps) == 3
    assert aps[0].bssid == "00:1A:2B:10:20:01"
    assert aps[0].security_protocol == "WPA3"
    assert aps[0].band == "5 GHz"
    assert aps[0].vendor == "Cisco Systems"

    assert aps[1].ssid == "Coffee:Free"
    assert aps[1].security_protocol == "OPEN"
    assert aps[1].encryption_type == "None"

    assert aps[2].is_hidden is True
    assert aps[2].wps_observable is True
    assert aps[2].security_protocol == "WPA2"


def test_iw_scan_output_parsing():
    sample_iw = """
BSS 00:1a:2b:10:20:01(on wlan0)
\tfreq: 5180
\tsignal: -48.00 dBm
\tSSID: MDesigns-Corp
\tRSN:\t * Version: 1
\t\t * Authentication suites: SAE
BSS 00:50:ba:77:88:99(on wlan0)
\tfreq: 2437
\tsignal: -72.00 dBm
\tcapability: ESS Privacy ShortSlotTime
\tSSID: LegacyNet
\tDS Parameter set: channel 6
\tWPS:\t * Version: 1.0
"""
    normalizer = WirelessDataNormalizer()
    aps = normalizer.parse_iw_scan_output(sample_iw)

    assert len(aps) == 2
    assert aps[0].security_protocol == "WPA2/WPA3"
    assert aps[0].channel == 36
    assert aps[0].signal_dbm == -48

    assert aps[1].security_protocol == "WEP"
    assert aps[1].wps_observable is True
    assert aps[1].channel == 6


def test_mock_wireless_provider():
    provider = create_provider("mock")
    assert isinstance(provider, MockWirelessProvider)
    ifaces = provider.list_interfaces()
    assert len(ifaces) >= 1
    assert ifaces[0].is_mock is True

    aps = provider.scan_access_points()
    assert len(aps) >= 8
    protocols = {ap.security_protocol for ap in aps}
    assert "WPA3" in protocols
    assert "OPEN" in protocols

    devices = provider.scan_devices()
    assert len(devices) >= 5

    snap = provider.collect_traffic_snapshot()
    assert snap.total_packets > 0
    assert snap.total_bytes > 0
