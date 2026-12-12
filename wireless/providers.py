"""Passive wireless discovery providers (NetworkManager, iw, and Mock)."""

from __future__ import annotations

import platform
import random
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import List

from utils.logging_config import get_logger
from wireless.linux_passive import (
    collect_linux_iw_stations,
    collect_linux_tshark_passive,
    read_linux_net_stats,
)
from wireless.normalizer import WirelessDataNormalizer
from wireless.schemas import (
    ObservedAP,
    ObservedDevice,
    TrafficSnapshot,
    WirelessInterfaceInfo,
)

logger = get_logger("wireless.providers")


class BaseWirelessProvider(ABC):
    """Abstract strictly-passive wireless discovery provider.

    Implementations MUST NOT automatically connect to networks, inject frames,
    or disrupt neighboring wireless infrastructure.
    """

    provider_name: str = "base"

    @abstractmethod
    def list_interfaces(self) -> List[WirelessInterfaceInfo]:
        """Return available wireless interfaces."""

    @abstractmethod
    def scan_access_points(self, interface: str = "") -> List[ObservedAP]:
        """Perform a passive, read-only scan for nearby access points."""

    @abstractmethod
    def scan_devices(self, interface: str = "") -> List[ObservedDevice]:
        """Return passively observable wireless device metadata."""

    @abstractmethod
    def collect_traffic_snapshot(self, interface: str = "") -> TrafficSnapshot:
        """Return aggregate traffic metrics without capturing secrets or payloads."""


class NetworkManagerProvider(BaseWirelessProvider):
    """Passive wireless scanner using Linux NetworkManager (`nmcli`)."""

    provider_name = "nmcli"

    def __init__(self, normalizer: WirelessDataNormalizer | None = None) -> None:
        self._normalizer = normalizer or WirelessDataNormalizer()

    @staticmethod
    def is_available() -> bool:
        return platform.system().lower() == "linux" and shutil.which("nmcli") is not None

    def list_interfaces(self) -> List[WirelessInterfaceInfo]:
        if not self.is_available():
            return []
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "dev"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            interfaces: List[WirelessInterfaceInfo] = []
            for line in proc.stdout.splitlines():
                parts = line.strip().split(":")
                if len(parts) >= 3 and parts[1] == "wifi":
                    interfaces.append(
                        WirelessInterfaceInfo(
                            name=parts[0],
                            driver="NetworkManager",
                            mode="managed",
                            is_up=parts[2] != "unavailable",
                        )
                    )
            return interfaces
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("nmcli interface listing failed: %s", exc)
            return []

    def scan_access_points(self, interface: str = "") -> List[ObservedAP]:
        if not self.is_available():
            return []
        cmd = [
            "nmcli",
            "-t",
            "-f",
            "BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY",
            "dev",
            "wifi",
            "list",
        ]
        if interface:
            cmd.extend(["ifname", interface])
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=12, check=False
            )
            if proc.returncode != 0:
                logger.warning("nmcli scan returned code %s: %s", proc.returncode, proc.stderr.strip())
                return []
            return self._normalizer.parse_nmcli_output(proc.stdout)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.error("nmcli scan error: %s", exc)
            return []

    def scan_devices(self, interface: str = "") -> List[ObservedDevice]:
        # Combine read-only iw station dump and header-only passive tshark if permitted
        devices = collect_linux_iw_stations(interface, self._normalizer._oui)
        if not devices and interface:
            tshark_devs, _ = collect_linux_tshark_passive(
                interface, duration_seconds=2, oui_lookup=self._normalizer._oui
            )
            devices.extend(tshark_devs)
        return devices

    def collect_traffic_snapshot(self, interface: str = "") -> TrafficSnapshot:
        """Read passive aggregate counters from tshark summary or /sys/class/net."""
        if interface:
            _, tshark_snap = collect_linux_tshark_passive(
                interface, duration_seconds=2, oui_lookup=self._normalizer._oui
            )
            if tshark_snap is not None and tshark_snap.total_packets > 0:
                return tshark_snap

        total_pkts, total_bytes = read_linux_net_stats(interface)
        return TrafficSnapshot(
            total_packets=total_pkts,
            total_bytes=total_bytes,
            protocol_distribution={"802.11-Aggregate": total_pkts} if total_pkts else {},
            active_device_count=0,
            management_frame_ratio=0.0,
            suspicious_indicators=[],
        )


class LinuxIwProvider(BaseWirelessProvider):
    """Passive wireless scanner using Linux `iw` utility."""

    provider_name = "iw"

    def __init__(self, normalizer: WirelessDataNormalizer | None = None) -> None:
        self._normalizer = normalizer or WirelessDataNormalizer()

    @staticmethod
    def is_available() -> bool:
        return platform.system().lower() == "linux" and shutil.which("iw") is not None

    def list_interfaces(self) -> List[WirelessInterfaceInfo]:
        if not self.is_available():
            return []
        try:
            proc = subprocess.run(
                ["iw", "dev"], capture_output=True, text=True, timeout=8, check=False
            )
            interfaces: List[WirelessInterfaceInfo] = []
            current_name = None
            current_mac = ""
            current_mode = "managed"
            for raw in proc.stdout.splitlines():
                line = raw.strip()
                if line.startswith("Interface "):
                    if current_name:
                        interfaces.append(
                            WirelessInterfaceInfo(
                                name=current_name,
                                driver="nl80211/iw",
                                mode=current_mode,
                                mac_address=current_mac,
                            )
                        )
                    current_name = line.split()[1]
                    current_mac = ""
                    current_mode = "managed"
                elif line.startswith("addr "):
                    current_mac = line.split()[1].upper()
                elif line.startswith("type "):
                    current_mode = line.split()[1]
            if current_name:
                interfaces.append(
                    WirelessInterfaceInfo(
                        name=current_name,
                        driver="nl80211/iw",
                        mode=current_mode,
                        mac_address=current_mac,
                    )
                )
            return interfaces
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("iw interface listing failed: %s", exc)
            return []

    def scan_access_points(self, interface: str = "") -> List[ObservedAP]:
        if not self.is_available() or not interface:
            return []
        try:
            proc = subprocess.run(
                ["iw", "dev", interface, "scan", "passive"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                logger.warning("iw passive scan failed: %s", proc.stderr.strip())
                return []
            return self._normalizer.parse_iw_scan_output(proc.stdout)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.error("iw scan error: %s", exc)
            return []

    def scan_devices(self, interface: str = "") -> List[ObservedDevice]:
        devices = collect_linux_iw_stations(interface, self._normalizer._oui)
        if not devices and interface:
            tshark_devs, _ = collect_linux_tshark_passive(
                interface, duration_seconds=2, oui_lookup=self._normalizer._oui
            )
            devices.extend(tshark_devs)
        return devices

    def collect_traffic_snapshot(self, interface: str = "") -> TrafficSnapshot:
        if interface:
            _, tshark_snap = collect_linux_tshark_passive(
                interface, duration_seconds=2, oui_lookup=self._normalizer._oui
            )
            if tshark_snap is not None and tshark_snap.total_packets > 0:
                return tshark_snap
        total_pkts, total_bytes = read_linux_net_stats(interface)
        return TrafficSnapshot(
            total_packets=total_pkts,
            total_bytes=total_bytes,
            protocol_distribution={"802.11-Aggregate": total_pkts} if total_pkts else {},
            active_device_count=0,
        )


class MockWirelessProvider(BaseWirelessProvider):
    """Deterministic hardware-free mock provider for labs, demos, and automated tests."""

    provider_name = "mock"

    def __init__(
        self,
        normalizer: WirelessDataNormalizer | None = None,
        seed: int | None = 42,
    ) -> None:
        self._normalizer = normalizer or WirelessDataNormalizer()
        self._rng = random.Random(seed)
        self._tick = 0

    def list_interfaces(self) -> List[WirelessInterfaceInfo]:
        return [
            WirelessInterfaceInfo(
                name="mock-wlan0",
                driver="mwifi-virtual-sim",
                mode="passive-monitor-sim",
                mac_address="02:4D:44:00:00:01",
                is_up=True,
                is_mock=True,
            ),
            WirelessInterfaceInfo(
                name="mock-wlan1",
                driver="mwifi-virtual-sim",
                mode="managed-sim",
                mac_address="02:4D:44:00:00:02",
                is_up=True,
                is_mock=True,
            ),
        ]

    def scan_access_points(self, interface: str = "") -> List[ObservedAP]:
        self._tick += 1
        jitter = lambda base: max(-95, min(-25, base + self._rng.randint(-3, 3)))

        raw_aps = [
            # Legitimate enterprise WPA3/WPA2 networks
            ("MDesigns-Corp", "00:1A:2B:10:20:01", 36, 5180, jitter(-44), "WPA3", False),
            ("MDesigns-Corp", "00:1A:2B:10:20:02", 44, 5220, jitter(-53), "WPA2/WPA3", False),
            ("MDesigns-Staff", "D8:C7:C8:30:40:01", 6, 2437, jitter(-50), "WPA2 802.1X", False),
            ("MDesigns-Guest", "F0:9F:C2:50:60:01", 11, 2462, jitter(-58), "WPA2", False),
            # Suspicious rogue AP: duplicate SSID 'MDesigns-Corp' with OPEN security & strong signal
            ("MDesigns-Corp", "DE:AD:B0:99:88:77", 6, 2437, jitter(-34 if self._tick % 2 == 0 else -64), "OPEN", False),
            # Open public hotspot
            ("CoffeeHouse_Free_WiFi", "18:D6:C7:11:22:33", 1, 2412, jitter(-62), "OPEN", False),
            # Legacy WPA2 with WPS observable
            ("LabPrinter-Net", "3C:D9:2B:44:55:66", 6, 2437, jitter(-66), "WPA2 WPS", True),
            # Deprecated WEP network
            ("LegacyWarehouse", "00:50:BA:77:88:99", 6, 2437, jitter(-74), "WEP", False),
            # Congested channel 6 APs
            ("Neighbor-IoT", "50:C7:BF:AA:BB:01", 6, 2437, jitter(-71), "WPA2", True),
            ("Hidden-Backhaul", "78:8A:20:CC:DD:01", 149, 5745, jitter(-61), "WPA3", False),
        ]

        observed: List[ObservedAP] = []
        for ssid, bssid, chan, freq, sig, sec, wps in raw_aps:
            effective_ssid = "" if ssid == "Hidden-Backhaul" else ssid
            observed.append(
                self._normalizer.normalize_ap(
                    ssid=effective_ssid,
                    bssid=bssid,
                    channel=chan,
                    frequency_mhz=freq,
                    signal_dbm=sig,
                    raw_security=sec,
                    wps_observable=wps,
                )
            )
        return observed

    def scan_devices(self, interface: str = "") -> List[ObservedDevice]:
        raw_devices = [
            ("3C:22:FB:11:00:01", "00:1A:2B:10:20:01", -48, "Laptop / Workstation"),
            ("34:E6:AD:22:00:02", "00:1A:2B:10:20:01", -54, "Laptop / Workstation"),
            ("FC:FB:29:33:00:03", "F0:9F:C2:50:60:01", -61, "Mobile Device"),
            ("F4:F5:D8:44:00:04", "D8:C7:C8:30:40:01", -59, "Mobile Device"),
            ("B8:27:EB:55:00:05", "3C:D9:2B:44:55:66", -67, "IoT / Embedded"),
            ("5C:BA:37:66:00:06", "DE:AD:B0:99:88:77", -42, "Laptop / Workstation"),
            ("A6:11:22:33:44:55", None, -73, "Unassociated Probe"),
        ]
        devices: List[ObservedDevice] = []
        for mac, bssid, sig, dtype in raw_devices:
            devices.append(
                ObservedDevice(
                    mac_address=mac,
                    vendor=self._normalizer._oui.lookup(mac),
                    signal_dbm=sig + self._rng.randint(-2, 2),
                    associated_bssid=bssid,
                    device_type=dtype,
                )
            )
        return devices

    def collect_traffic_snapshot(self, interface: str = "") -> TrafficSnapshot:
        mgmt = self._rng.randint(120, 340)
        data_https = self._rng.randint(600, 1400)
        dns_pkts = self._rng.randint(80, 220)
        arp_dhcp = self._rng.randint(30, 90)
        other = self._rng.randint(40, 110)
        total_pkts = mgmt + data_https + dns_pkts + arp_dhcp + other
        total_bytes = total_pkts * self._rng.randint(320, 680)
        mgmt_ratio = round(mgmt / max(1, total_pkts), 3)

        indicators: List[str] = []
        if mgmt_ratio > 0.25:
            indicators.append(
                f"Elevated 802.11 management frame ratio ({mgmt_ratio * 100:.1f}%) — review for beacon/probe anomalies."
            )
        if dns_pkts > 190:
            indicators.append(
                f"High aggregate DNS query volume ({dns_pkts} packets/window) — passive anomaly indicator."
            )

        return TrafficSnapshot(
            total_packets=total_pkts,
            total_bytes=total_bytes,
            protocol_distribution={
                "TLS/HTTPS": data_https,
                "802.11-Mgmt": mgmt,
                "DNS": dns_pkts,
                "DHCP/ARP": arp_dhcp,
                "Other-IP": other,
            },
            active_device_count=self._rng.randint(5, 8),
            management_frame_ratio=mgmt_ratio,
            suspicious_indicators=indicators,
        )


def create_provider(
    mode: str = "auto", normalizer: WirelessDataNormalizer | None = None
) -> BaseWirelessProvider:
    """Factory creating the appropriate passive wireless provider."""
    norm = normalizer or WirelessDataNormalizer()
    selected = (mode or "auto").lower().strip()

    if selected == "mock":
        return MockWirelessProvider(norm)
    if selected == "nmcli":
        return NetworkManagerProvider(norm) if NetworkManagerProvider.is_available() else MockWirelessProvider(norm)
    if selected == "iw":
        return LinuxIwProvider(norm) if LinuxIwProvider.is_available() else MockWirelessProvider(norm)

    # Auto mode: prefer nmcli on Linux, then iw, otherwise fall back cleanly to Mock
    if NetworkManagerProvider.is_available():
        return NetworkManagerProvider(norm)
    if LinuxIwProvider.is_available():
        return LinuxIwProvider(norm)
    return MockWirelessProvider(norm)
