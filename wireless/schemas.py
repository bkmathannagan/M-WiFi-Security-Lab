"""Typed data transfer objects for passive wireless observations."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Optional


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class WirelessInterfaceInfo:
    """Metadata for a host wireless network interface."""

    name: str
    driver: str = "unknown"
    mode: str = "managed"
    mac_address: str = ""
    is_up: bool = True
    is_mock: bool = False


@dataclass
class ObservedAP:
    """Normalized passive observation of a wireless access point."""

    ssid: str
    bssid: str
    channel: int
    frequency_mhz: int
    signal_dbm: int
    signal_quality: int
    encryption_type: str
    security_protocol: str
    vendor: str = "Unknown"
    band: str = "2.4 GHz"
    wps_observable: bool = False
    is_hidden: bool = False
    observed_at: datetime = field(default_factory=_now)


@dataclass
class ObservedDevice:
    """Passively observed wireless station/client metadata."""

    mac_address: str
    vendor: str = "Unknown"
    signal_dbm: int = -75
    associated_bssid: Optional[str] = None
    device_type: str = "Station"
    observed_at: datetime = field(default_factory=_now)


@dataclass
class TrafficSnapshot:
    """Aggregate, non-intrusive passive network traffic metrics (no payloads or secrets)."""

    timestamp: datetime = field(default_factory=_now)
    total_packets: int = 0
    total_bytes: int = 0
    protocol_distribution: Dict[str, int] = field(default_factory=dict)
    active_device_count: int = 0
    management_frame_ratio: float = 0.0
    suspicious_indicators: list[str] = field(default_factory=list)
