"""Parsers and normalizers for Linux nmcli, iw, and raw passive wireless scan data."""

from __future__ import annotations

import re
from typing import List, Tuple

from utils.oui_lookup import OUILookup
from utils.validators import (
    channel_to_frequency_mhz,
    dbm_to_quality,
    frequency_mhz_to_channel,
    frequency_to_band,
    normalize_bssid,
    quality_to_dbm,
)
from wireless.schemas import ObservedAP

_NMCLI_UNESCAPE = re.compile(r"\\(:)")
_IW_BSS_HEADER = re.compile(r"^BSS\s+([0-9a-fA-F:]{17})")


class WirelessDataNormalizer:
    """Normalizes raw wireless scan outputs into typed ObservedAP records."""

    def __init__(self, oui_lookup: OUILookup | None = None) -> None:
        self._oui = oui_lookup or OUILookup()

    def normalize_security(self, raw_security: str, wps_flag: bool = False) -> Tuple[str, str, bool]:
        """Return (security_protocol, encryption_type, wps_observable) from raw flags."""
        text = (raw_security or "").upper().strip()
        wps = wps_flag or ("WPS" in text)

        if not text or text in ("--", "NONE", "OPEN"):
            return "OPEN", "None", wps
        if "OWE" in text:
            return "OWE", "AES-CCMP (Opportunistic)", wps
        if "WPA3" in text or "SAE" in text:
            if "802.1X" in text or "EAP" in text or "ENTERPRISE" in text:
                return "WPA3-Enterprise", "AES-GCMP-256", wps
            if "WPA2" in text:
                return "WPA2/WPA3", "AES-CCMP / GCMP", wps
            return "WPA3", "AES-GCMP / CCMP", wps
        if "WPA2" in text or "RSN" in text:
            if "802.1X" in text or "EAP" in text or "ENTERPRISE" in text:
                return "WPA2-Enterprise", "AES-CCMP", wps
            if "TKIP" in text:
                return "WPA2", "TKIP/CCMP", wps
            return "WPA2", "AES-CCMP", wps
        if "WPA" in text:
            return "WPA", "TKIP", wps
        if "WEP" in text:
            return "WEP", "WEP-RC4", wps
        return text[:32], "Unknown", wps

    def normalize_ap(
        self,
        ssid: str,
        bssid: str,
        channel: int = 0,
        frequency_mhz: int = 0,
        signal_dbm: int | None = None,
        signal_quality: int | None = None,
        raw_security: str = "",
        wps_observable: bool = False,
    ) -> ObservedAP:
        """Normalize individual fields into a consistent ObservedAP record."""
        norm_bssid = normalize_bssid(bssid)
        clean_ssid = (ssid or "").strip()
        is_hidden = clean_ssid in ("", "--", "<Hidden SSID>")
        display_ssid = "" if is_hidden else clean_ssid

        freq = int(frequency_mhz or 0)
        chan = int(channel or 0)
        if freq == 0 and chan > 0:
            freq = channel_to_frequency_mhz(chan)
        elif chan == 0 and freq > 0:
            chan = frequency_mhz_to_channel(freq)

        if signal_dbm is None and signal_quality is not None:
            sig_qual = max(0, min(100, int(signal_quality)))
            sig_dbm = quality_to_dbm(sig_qual)
        elif signal_dbm is not None:
            sig_dbm = int(signal_dbm)
            sig_qual = (
                max(0, min(100, int(signal_quality)))
                if signal_quality is not None
                else dbm_to_quality(sig_dbm)
            )
        else:
            sig_dbm = -100
            sig_qual = 0

        protocol, encryption, wps = self.normalize_security(raw_security, wps_observable)
        vendor = self._oui.lookup(norm_bssid)
        band = frequency_to_band(freq)

        return ObservedAP(
            ssid=display_ssid,
            bssid=norm_bssid,
            channel=chan,
            frequency_mhz=freq,
            signal_dbm=sig_dbm,
            signal_quality=sig_qual,
            encryption_type=encryption,
            security_protocol=protocol,
            vendor=vendor,
            band=band,
            wps_observable=wps,
            is_hidden=is_hidden,
        )

    def parse_nmcli_output(self, raw_output: str) -> List[ObservedAP]:
        """Parse `nmcli -t -f BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY dev wifi list` output."""
        results: List[ObservedAP] = []
        for raw_line in raw_output.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            fields = self._split_nmcli_escaped(line)
            if len(fields) < 6:
                continue

            bssid_raw, ssid_raw, chan_raw, freq_raw, sig_raw, sec_raw = fields[:6]
            if not bssid_raw:
                continue

            try:
                chan = int(chan_raw) if chan_raw.isdigit() else 0
            except ValueError:
                chan = 0

            freq_match = re.search(r"(\d+)", freq_raw)
            freq = int(freq_match.group(1)) if freq_match else 0

            try:
                quality = int(sig_raw) if sig_raw.isdigit() else 0
            except ValueError:
                quality = 0

            results.append(
                self.normalize_ap(
                    ssid=ssid_raw,
                    bssid=bssid_raw,
                    channel=chan,
                    frequency_mhz=freq,
                    signal_quality=quality,
                    raw_security=sec_raw,
                )
            )
        return results

    def parse_iw_scan_output(self, raw_output: str) -> List[ObservedAP]:
        """Parse passive `iw dev <iface> scan` output into ObservedAP records."""
        results: List[ObservedAP] = []
        current: dict | None = None

        def _flush(block: dict | None) -> None:
            if not block or not block.get("bssid"):
                return
            sec_tokens = block.get("security_tokens", [])
            raw_sec = " ".join(sec_tokens) if sec_tokens else (
                "WEP" if block.get("privacy") else "OPEN"
            )
            results.append(
                self.normalize_ap(
                    ssid=block.get("ssid", ""),
                    bssid=block["bssid"],
                    channel=block.get("channel", 0),
                    frequency_mhz=block.get("freq", 0),
                    signal_dbm=block.get("signal_dbm"),
                    raw_security=raw_sec,
                    wps_observable=block.get("wps", False),
                )
            )

        for raw_line in raw_output.splitlines():
            header_match = _IW_BSS_HEADER.match(raw_line)
            if header_match:
                _flush(current)
                current = {"bssid": header_match.group(1), "security_tokens": []}
                continue
            if current is None:
                continue

            stripped = raw_line.strip()
            if stripped.startswith("freq:"):
                val = stripped.split(":", 1)[1].strip()
                if val.isdigit():
                    current["freq"] = int(val)
            elif stripped.startswith("signal:"):
                match = re.search(r"(-?\d+)", stripped)
                if match:
                    current["signal_dbm"] = int(match.group(1))
            elif stripped.startswith("SSID:"):
                current["ssid"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("DS Parameter set: channel"):
                match = re.search(r"channel\s+(\d+)", stripped)
                if match:
                    current["channel"] = int(match.group(1))
            elif stripped.startswith("capability:") and "Privacy" in stripped:
                current["privacy"] = True
            elif stripped.startswith("RSN:"):
                current["security_tokens"].append("WPA2")
            elif "SAE" in stripped:
                current["security_tokens"].append("WPA3")
            elif stripped.startswith("WPA:"):
                current["security_tokens"].append("WPA")
            elif "WPS:" in stripped:
                current["wps"] = True

        _flush(current)
        return results

    @staticmethod
    def _split_nmcli_escaped(line: str) -> List[str]:
        """Split nmcli terse colon-delimited line while respecting `\\:` escapes."""
        parts: List[str] = []
        buf: List[str] = []
        escaped = False
        for ch in line:
            if escaped:
                buf.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == ":":
                parts.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
        parts.append("".join(buf))
        return parts
