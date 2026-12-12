"""Strictly passive Linux device & aggregate traffic telemetry helpers.

SAFETY GUARANTEE:
- Receive-only / read-only OS queries (`shell=False`, strict timeouts).
- Never injects 802.11 frames, never captures payloads, passwords, or secrets.
- Extracts only aggregate packet/byte counters, protocol names, and signal/MAC metadata.
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

from utils.logging_config import get_logger
from utils.oui_lookup import OUILookup
from utils.validators import is_valid_mac, normalize_bssid
from wireless.schemas import ObservedDevice, TrafficSnapshot

logger = get_logger("wireless.linux_passive")

_STATION_HEADER = re.compile(r"^Station\s+([0-9a-fA-F:]{17})\s+\(on\s+(\S+)\)")
_INT_RE = re.compile(r"(-?\d+)")


def parse_iw_station_dump(
    raw_output: str, oui_lookup: OUILookup | None = None
) -> List[ObservedDevice]:
    """Parse `iw dev <iface> station dump` into passive ObservedDevice records."""
    oui = oui_lookup or OUILookup()
    devices: List[ObservedDevice] = []
    current: dict | None = None

    def _flush(entry: dict | None) -> None:
        if not entry or not entry.get("mac"):
            return
        mac = normalize_bssid(entry["mac"])
        if not is_valid_mac(mac):
            return
        devices.append(
            ObservedDevice(
                mac_address=mac,
                vendor=oui.lookup(mac),
                signal_dbm=int(entry.get("signal_dbm", -75)),
                associated_bssid=None,
                device_type="Associated Station (iw)",
            )
        )

    for raw_line in raw_output.splitlines():
        match = _STATION_HEADER.match(raw_line.strip())
        if match:
            _flush(current)
            current = {"mac": match.group(1), "iface": match.group(2)}
            continue
        if current is None:
            continue

        stripped = raw_line.strip()
        if stripped.startswith("signal:") or stripped.startswith("signal avg:"):
            m = _INT_RE.search(stripped)
            if m and "signal_dbm" not in current:
                current["signal_dbm"] = int(m.group(1))

    _flush(current)
    return devices


def parse_tshark_passive_summary(
    raw_output: str, oui_lookup: OUILookup | None = None
) -> Tuple[List[ObservedDevice], TrafficSnapshot]:
    """Parse header-only `tshark -T fields` lines into devices and aggregate traffic stats.

    Expected tab-separated fields (zero payload fields):
        wlan.sa <TAB> wlan.bssid <TAB> radiotap.dbm_antsignal <TAB> frame.len <TAB> _ws.col.Protocol
    """
    oui = oui_lookup or OUILookup()
    device_map: Dict[str, ObservedDevice] = {}
    proto_counts: Counter = Counter()
    total_packets = 0
    total_bytes = 0
    mgmt_packets = 0

    for raw_line in raw_output.splitlines():
        if not raw_line.strip():
            continue
        parts = raw_line.split("\t")
        if len(parts) < 5:
            continue

        sa_raw, bssid_raw, sig_raw, len_raw, proto_raw = [p.strip() for p in parts[:5]]
        total_packets += 1
        try:
            total_bytes += max(0, int(len_raw))
        except ValueError:
            pass

        proto = proto_raw or "802.11"
        proto_counts[proto] += 1
        if "802.11" in proto.upper() or "MGMT" in proto.upper() or "EAPOL" in proto.upper():
            mgmt_packets += 1

        sa = normalize_bssid(sa_raw)
        bssid = normalize_bssid(bssid_raw) if is_valid_mac(bssid_raw) else None
        if is_valid_mac(sa) and sa != "FF:FF:FF:FF:FF:FF":
            sig_match = _INT_RE.search(sig_raw)
            sig_dbm = int(sig_match.group(1)) if sig_match else -75
            device_map[sa] = ObservedDevice(
                mac_address=sa,
                vendor=oui.lookup(sa),
                signal_dbm=sig_dbm,
                associated_bssid=bssid if bssid != sa else None,
                device_type="Passively Observed Station",
            )

    mgmt_ratio = round(mgmt_packets / max(1, total_packets), 3)
    indicators: List[str] = []
    if total_packets >= 20 and mgmt_ratio > 0.35:
        indicators.append(
            f"Elevated 802.11 management frame ratio ({mgmt_ratio * 100:.1f}%) observed via passive capture."
        )

    snapshot = TrafficSnapshot(
        total_packets=total_packets,
        total_bytes=total_bytes,
        protocol_distribution=dict(proto_counts.most_common(8)),
        active_device_count=len(device_map),
        management_frame_ratio=mgmt_ratio,
        suspicious_indicators=indicators,
    )
    return list(device_map.values()), snapshot


def collect_linux_iw_stations(
    interface: str, oui_lookup: OUILookup | None = None
) -> List[ObservedDevice]:
    """Run passive `iw dev <iface> station dump` on Linux if available."""
    if platform.system().lower() != "linux" or not interface or shutil.which("iw") is None:
        return []
    try:
        proc = subprocess.run(
            ["iw", "dev", interface, "station", "dump"],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return parse_iw_station_dump(proc.stdout, oui_lookup)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("iw station dump unavailable on %s: %s", interface, exc)
        return []


def collect_linux_tshark_passive(
    interface: str,
    duration_seconds: int = 3,
    oui_lookup: OUILookup | None = None,
) -> Tuple[List[ObservedDevice], TrafficSnapshot | None]:
    """Run short, header-only passive tshark summary capture on Linux if permitted."""
    if platform.system().lower() != "linux" or not interface or shutil.which("tshark") is None:
        return [], None

    cmd = [
        "tshark",
        "-i",
        interface,
        "-a",
        f"duration:{max(1, min(10, int(duration_seconds)))}",
        "-T",
        "fields",
        "-e",
        "wlan.sa",
        "-e",
        "wlan.bssid",
        "-e",
        "radiotap.dbm_antsignal",
        "-e",
        "frame.len",
        "-e",
        "_ws.col.Protocol",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=duration_seconds + 5,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return [], None
        return parse_tshark_passive_summary(proc.stdout, oui_lookup)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Passive tshark summary unavailable on %s: %s", interface, exc)
        return [], None


def read_linux_net_stats(interface: str) -> Tuple[int, int]:
    """Read aggregate RX+TX packet and byte counters from /sys/class/net."""
    if platform.system().lower() != "linux" or not interface:
        return 0, 0
    base = Path("/sys/class/net") / interface / "statistics"
    if not base.is_dir():
        return 0, 0

    def _read_int(name: str) -> int:
        try:
            return int((base / name).read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return 0

    total_pkts = _read_int("rx_packets") + _read_int("tx_packets")
    total_bytes = _read_int("rx_bytes") + _read_int("tx_bytes")
    return total_pkts, total_bytes
