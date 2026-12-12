"""Independently developed IEEE OUI vendor lookup utility with IEEE CSV/TXT import support."""

from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Dict, Optional

from utils.validators import normalize_bssid

_IEEE_TXT_HEX_RE = re.compile(r"^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$")

# Curated built-in OUI prefix table (uppercase 6-hex prefix -> Vendor Name)
BUILTIN_OUI_TABLE: Dict[str, str] = {
    "001A2B": "Cisco Systems",
    "001B63": "Apple, Inc.",
    "00236C": "Apple, Inc.",
    "3C22FB": "Apple, Inc.",
    "A483E7": "Apple, Inc.",
    "B827EB": "Raspberry Pi Foundation",
    "DC4A3E": "Hewlett Packard",
    "3CD92B": "Hewlett Packard",
    "001788": "Philips Lighting BV",
    "001E58": "D-Link Corporation",
    "0050BA": "D-Link Corporation",
    "18D6C7": "TP-Link Technologies",
    "50C7BF": "TP-Link Technologies",
    "C025E9": "TP-Link Technologies",
    "204E7F": "NETGEAR",
    "A040A0": "NETGEAR",
    "74DA38": "Edimax Technology",
    "F09FC2": "Ubiquiti Networks",
    "788A20": "Ubiquiti Networks",
    "24A43C": "Ubiquiti Networks",
    "00180A": "Cisco Meraki",
    "881544": "Cisco Meraki",
    "CC46D6": "Cisco Systems",
    "D8C7C8": "Aruba Networks (HPE)",
    "9C1C12": "Aruba Networks (HPE)",
    "48AD08": "Huawei Technologies",
    "68CC6E": "Huawei Technologies",
    "5CBA37": "Microsoft Corporation",
    "281878": "Microsoft Corporation",
    "00155D": "Microsoft Hyper-V",
    "AC220B": "ASUSTek Computer",
    "38D547": "ASUSTek Computer",
    "001D7E": "Cisco-Linksys",
    "E8DE27": "TP-Link Technologies",
    "F4F5D8": "Google, Inc.",
    "3C5AB4": "Google, Inc.",
    "8C8590": "Apple, Inc.",
    "40B076": "ASUSTek Computer",
    "000C29": "VMware, Inc.",
    "080027": "Oracle VirtualBox",
    "14CC20": "TP-Link Technologies",
    "BC5FF4": "ASRock Incorporation",
    "34E6AD": "Intel Corporate",
    "8086F2": "Intel Corporate",
    "94659C": "Intel Corporate",
    "FCFB29": "Samsung Electronics",
    "D022BE": "Samsung Electronics",
    "00163E": "XenSource, Inc.",
    "DEADB0": "Unknown / Randomized Lab MAC",
}


class OUILookup:
    """Resolves MAC addresses / BSSIDs to manufacturer names."""

    def __init__(self, extra_oui_file: Optional[Path] = None) -> None:
        self._table: Dict[str, str] = dict(BUILTIN_OUI_TABLE)
        if extra_oui_file and extra_oui_file.is_file():
            self.load_oui_file(extra_oui_file)

    @property
    def entry_count(self) -> int:
        """Return total number of OUI prefixes loaded in memory."""
        return len(self._table)

    def load_oui_file(self, path: Path) -> int:
        """Load OUI mappings from official IEEE oui.csv, IEEE oui.txt, or pipe-delimited files."""
        if not path.is_file():
            raise FileNotFoundError(f"OUI file not found: {path}")

        suffix = path.suffix.lower()
        if suffix == ".csv":
            return self._load_ieee_csv(path)
        return self._load_text_or_delimited(path)

    def _load_ieee_csv(self, path: Path) -> int:
        """Parse official IEEE oui.csv (Registry,Assignment,Organization Name,Organization Address)."""
        loaded = 0
        with path.open("r", encoding="utf-8", errors="ignore", newline="") as handle:
            reader = csv.reader(handle)
            for row in reader:
                if not row:
                    continue
                # Official IEEE CSV: ["MA-L", "002272", "American Micro-Fuel Device Corp.", "..."]
                if len(row) >= 3 and row[0].strip().upper() in ("MA-L", "MA-M", "MA-S", "OUI"):
                    prefix = row[1].replace(":", "").replace("-", "").strip().upper()[:6]
                    vendor = row[2].strip()
                elif len(row) >= 2:
                    prefix = row[0].replace(":", "").replace("-", "").strip().upper()[:6]
                    vendor = row[1].strip()
                else:
                    continue

                if len(prefix) == 6 and all(c in "0123456789ABCDEF" for c in prefix) and vendor:
                    self._table[prefix] = vendor
                    loaded += 1
        return loaded

    def _load_text_or_delimited(self, path: Path) -> int:
        """Parse official IEEE oui.txt (`XX-XX-XX (hex) Vendor`) or `PREFIX|Vendor` lines."""
        loaded = 0
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                # IEEE oui.txt format: "00-1A-2B   (hex)       Cisco Systems, Inc"
                hex_match = _IEEE_TXT_HEX_RE.match(line)
                if hex_match:
                    prefix = hex_match.group(1).replace("-", "").upper()
                    vendor = hex_match.group(2).strip()
                    if len(prefix) == 6 and vendor:
                        self._table[prefix] = vendor
                        loaded += 1
                    continue

                if "|" in line or "," in line:
                    sep = "|" if "|" in line else ","
                    parts = [p.strip() for p in line.split(sep)]
                    if len(parts) >= 2:
                        prefix = parts[0].replace(":", "").replace("-", "").upper()[:6]
                        if len(prefix) == 6 and all(c in "0123456789ABCDEF" for c in prefix) and parts[1]:
                            self._table[prefix] = parts[1]
                            loaded += 1
        return loaded

    def lookup(self, mac_address: Optional[str]) -> str:
        """Return vendor name for a MAC address, or 'Unknown' / 'Locally Administered'."""
        normalized = normalize_bssid(mac_address)
        if not normalized or len(normalized.replace(":", "")) < 6:
            return "Unknown"

        compact = normalized.replace(":", "")
        prefix = compact[:6]
        if prefix in self._table:
            return self._table[prefix]

        # Check IEEE Locally Administered Address (LAA) bit (bit 1 of first octet)
        try:
            first_octet = int(compact[:2], 16)
            if first_octet & 0x02:
                return "Locally Administered (Randomized)"
        except ValueError:
            pass

        return "Unknown"
