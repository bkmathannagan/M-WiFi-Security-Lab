"""Validation, normalization, and wireless RF conversion utilities."""

from __future__ import annotations

import hashlib
import re
from typing import Optional

MAC_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def normalize_bssid(mac: Optional[str]) -> str:
    """Normalize a MAC/BSSID address to uppercase colon-separated format."""
    if not mac:
        return ""
    cleaned = mac.strip().replace("-", ":").upper()
    if not MAC_PATTERN.match(cleaned):
        return cleaned
    return cleaned


def is_valid_mac(mac: Optional[str]) -> bool:
    """Return True if the string is a valid 48-bit MAC address."""
    if not mac:
        return False
    return bool(MAC_PATTERN.match(mac.strip()))


def pseudonymize_mac(mac: str, salt: str = "mwifi-privacy-salt") -> str:
    """Return a privacy-preserving pseudonymized identifier for a client MAC."""
    normalized = normalize_bssid(mac)
    digest = hashlib.sha256(f"{salt}:{normalized}".encode("utf-8")).hexdigest()[:12].upper()
    return f"DEV-{digest[:4]}-{digest[4:8]}-{digest[8:12]}"


def channel_to_frequency_mhz(channel: Optional[int]) -> int:
    """Convert an 802.11 channel number to center frequency in MHz."""
    if channel is None or channel <= 0:
        return 0
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if channel == 14:
        return 2484
    if 32 <= channel <= 177:
        return 5000 + channel * 5
    return 0


def frequency_mhz_to_channel(freq_mhz: Optional[int]) -> int:
    """Convert center frequency in MHz to an 802.11 channel number."""
    if freq_mhz is None or freq_mhz <= 0:
        return 0
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5160 <= freq_mhz <= 5885:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    return 0


def frequency_to_band(freq_mhz: Optional[int]) -> str:
    """Classify an RF frequency in MHz into 2.4 GHz, 5 GHz, or 6 GHz."""
    if not freq_mhz:
        return "Unknown"
    if 2400 <= freq_mhz <= 2500:
        return "2.4 GHz"
    if 5000 <= freq_mhz <= 5900:
        return "5 GHz"
    if 5925 <= freq_mhz <= 7125:
        return "6 GHz"
    return "Unknown"


def quality_to_dbm(quality_percent: int) -> int:
    """Estimate RSSI in dBm from a 0-100 signal quality percentage."""
    clamped = max(0, min(100, int(quality_percent)))
    if clamped >= 100:
        return -35
    return int((clamped / 2.0) - 100)


def dbm_to_quality(signal_dbm: int) -> int:
    """Convert RSSI in dBm to a 0-100 signal quality percentage."""
    if signal_dbm >= -50:
        return 100
    if signal_dbm <= -100:
        return 0
    return int(2 * (signal_dbm + 100))
