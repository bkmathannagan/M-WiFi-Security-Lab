"""Compliance Framework Mapper (NIST SP 800-153, CIS Controls v8, PCI-DSS v4.0)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from models.entities import SecurityFinding


@dataclass(frozen=True)
class ComplianceMapping:
    """Mapped regulatory and best-practice controls for a wireless finding."""

    nist_800_153: str
    cis_v8: str
    pci_dss_v4: str

    def as_compact_string(self) -> str:
        return f"NIST: {self.nist_800_153} | CIS: {self.cis_v8} | PCI-DSS: {self.pci_dss_v4}"


_CODE_MAPPINGS: Dict[str, ComplianceMapping] = {
    "WLAN-OPEN-001": ComplianceMapping(
        nist_800_153="Sec 4.1 (IEEE 802.11i / WPA2-WPA3 Encryption)",
        cis_v8="CIS 12.6 (Use Secure Network Protocols)",
        pci_dss_v4="Req 4.2.1 (Strong Cryptography in Transit)",
    ),
    "WLAN-WEP-002": ComplianceMapping(
        nist_800_153="Sec 4.1 (Prohibit Deprecated WEP)",
        cis_v8="CIS 12.6 (Eliminate Insecure Protocols)",
        pci_dss_v4="Req 4.2.1 (Strong Cryptography Required)",
    ),
    "WLAN-WPA1-003": ComplianceMapping(
        nist_800_153="Sec 4.1 (Prohibit Legacy TKIP/WPA)",
        cis_v8="CIS 12.6 (Secure Wireless Protocols)",
        pci_dss_v4="Req 4.2.1 (Strong Cryptography Required)",
    ),
    "WLAN-TKIP-004": ComplianceMapping(
        nist_800_153="Sec 4.1 (Enforce AES-CCMP/GCMP Only)",
        cis_v8="CIS 4.1 (Secure Configuration Process)",
        pci_dss_v4="Req 2.2.7 (Secure Non-Console/Wireless Config)",
    ),
    "WLAN-WPS-005": ComplianceMapping(
        nist_800_153="Sec 4.2 (Disable Unnecessary Provisioning Services)",
        cis_v8="CIS 4.8 (Uninstall or Disable Unnecessary Services)",
        pci_dss_v4="Req 2.2.4 (Disable Unnecessary Functions)",
    ),
    "WLAN-HIDDEN-006": ComplianceMapping(
        nist_800_153="Sec 4.2 (Avoid Security-by-Obscurity SSID Hiding)",
        cis_v8="CIS 12.1 (Ensure Network Infrastructure Up-to-Date)",
        pci_dss_v4="Req 2.2.1 (Configuration Standards)",
    ),
    "WLAN-ROGUE-007": ComplianceMapping(
        nist_800_153="Sec 5.1 (Rogue AP Detection & Wireless Monitoring)",
        cis_v8="CIS 13.6 (Monitor Network Traffic & Rogue Devices)",
        pci_dss_v4="Req 11.2.1 (Detect & Identify Unauthorized Wireless APs)",
    ),
    "WLAN-WPA3-INFO": ComplianceMapping(
        nist_800_153="Sec 4.1 (Modern WPA3-SAE Alignment)",
        cis_v8="CIS 12.6 (Secure Network Protocols Verified)",
        pci_dss_v4="Req 4.2.1 (Strong Cryptography Observed)",
    ),
}

_CONGESTION_MAPPING = ComplianceMapping(
    nist_800_153="Sec 3.2 (RF Spectrum Planning & Availability)",
    cis_v8="CIS 12.2 (Establish Secure Network Architecture)",
    pci_dss_v4="N/A (Operational RF Resilience)",
)

_DEFAULT_MAPPING = ComplianceMapping(
    nist_800_153="Sec 4.2 (WLAN Security Configuration)",
    cis_v8="CIS 12.1 (Maintain Network Infrastructure)",
    pci_dss_v4="Req 2.2.1 (System Configuration Standards)",
)


class ComplianceMapper:
    """Maps passive wireless security findings to NIST, CIS, and PCI-DSS controls."""

    @staticmethod
    def map_finding(finding: SecurityFinding) -> ComplianceMapping:
        code = (finding.finding_code or "").upper()
        if code in _CODE_MAPPINGS:
            return _CODE_MAPPINGS[code]
        if code.startswith("WLAN-CONGESTION"):
            return _CONGESTION_MAPPING
        return _DEFAULT_MAPPING

    @classmethod
    def summarize_controls(cls, findings: List[SecurityFinding]) -> Dict[str, List[str]]:
        """Return unique impacted controls grouped by compliance framework."""
        nist, cis, pci = set(), set(), set()
        for f in findings:
            if f.severity == "Info":
                continue
            m = cls.map_finding(f)
            nist.add(m.nist_800_153)
            cis.add(m.cis_v8)
            pci.add(m.pci_dss_v4)
        return {
            "NIST SP 800-153": sorted(nist),
            "CIS Controls v8": sorted(cis),
            "PCI-DSS v4.0": sorted(pci),
        }
