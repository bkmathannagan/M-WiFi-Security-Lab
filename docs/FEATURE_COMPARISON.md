# Feature Comparison & Provenance Matrix

This document compares the capabilities of the original **Wifiphisher** repository against **M WiFi Security Lab**, and clearly documents original research concepts versus independently developed components.

---

## 1. High-Level Feature Comparison

| Capability Area | Original `wifiphisher` | **M WiFi Security Lab** (Powered by M Designs) |
|---|---|---|
| **Primary Mission** | Offensive red-team rogue AP & credential phishing framework | Authorized wireless security auditing, defensive monitoring & cybersecurity awareness |
| **User Interface** | `curses` TUI + CLI flags | Modern PySide6 desktop GUI (dark/light themes, sidebar, cards, live PyQtGraph charts, tables, notification center) |
| **Wireless Discovery** | Scapy 2.4 GHz monitor-mode sniffer (`recon.py`); requires root + monitor card | Passive multi-band (2.4 / 5 / 6 GHz) discovery via `nmcli` / `iw` + built-in Mock provider; no auto-connect |
| **Security Protocol Detection** | `OPEN`, `WEP`, `WPA`, `WPA2`, `/WPS` (basic IE check) | `OPEN`, `WEP`, `WPA`, `WPA2-Personal/Enterprise`, `WPA3-SAE`, `WPA2/WPA3 Transition`, observable WPS indicators |
| **Rogue Access Point Handling** | **Creates** rogue APs (Evil Twin, KARMA, Known Beacons) | **Detects** rogue APs defensively (duplicate SSID, unexpected BSSID, encryption downgrade, RSSI anomalies, approved AP inventory) |
| **Client Disruption / Deauth** | Continuous 802.11 Deauth/Disas injection (`deauth.py`) | **Prohibited & Excluded** (strictly non-disruptive) |
| **Wireless Security Assessment** | None | Automated passive posture scoring (0–100 risk score), vulnerability classification, passive-evidence caveats, actionable mitigations |
| **Captive Portal Module** | Credential-harvesting phishing templates + malware delivery (`phishinghttp.py`) | Isolated `127.0.0.1` **Captive Portal Awareness Lab** with warning banners, URL verification training, synthetic-only inputs, and training reports |
| **Wireless Device Monitoring** | Tracks DHCP `Victims` connected to rogue AP (`victim.py`) | Passive observed device inventory (OUI vendor, RSSI, first/last seen, associated AP) with configurable privacy retention policies |
| **Traffic Monitoring** | MITM clear-text password/hash sniffer (`sniffer.py` / `net-creds`) | Defensive aggregate traffic stats (protocol distribution, volume graphs, suspicious indicators); zero credential/content capture |
| **Data Persistence** | None (in-memory + ephemeral `/tmp/` text files) | Normalized 12-table SQLite database via SQLAlchemy ORM with versioned migrations |
| **Audit Reporting** | Plain text credential/HTTP dump in `/tmp/` | Professional **PDF** (ReportLab), **Excel** (OpenPyXL), and **CSV** audit reports with charts, findings, evidence, and auditor details |
| **Authorization & Audit Trail** | None (README disclaimer only) | Mandatory pre-audit Authorization Confirmation dialog persisted to `audit_sessions` & `activity_logs` |
| **Testing & Mockability** | 5 legacy `unittest` files (1 skipped), requires hardware for most code | Comprehensive `pytest` suite with full Mock Wireless Provider (runs 100% hardware-free) |

---

## 2. Provenance Matrix: Original vs. Independently Developed Components

To maintain strict transparency and GPL-3.0 clean-room discipline:

| Component / Concept | Status in `research/wifiphisher` | Status in **M WiFi Security Lab** |
|---|---|---|
| `pywifiphisher.py`, `accesspoint.py`, `firewall.py`, `opmode.py`, `sniffer.py`, `phishinghttp.py`, `phishingpage.py`, `tui.py`, `victim.py` | Original GPL-3.0 code (read-only research reference) | **Not reused.** Replaced by independently written layered architecture (`presentation/`, `application/`, `services/`, `wireless/`, `security/`, `database/`, `repositories/`, `reporting/`). |
| `extensions/deauth.py`, `knownbeacons.py`, `lure10.py`, `wpspbc.py`, `handshakeverify.py`, `roguehostapdinfo.py` | Original offensive GPL-3.0 extensions | **Permanently excluded.** No offensive or packet-injection extensions exist in M WiFi Security Lab. |
| `data/phishing-pages/*` (`firmware-upgrade`, `oauth-login`, `plugin_update`, `wifi_connect`) | Original credential/malware phishing templates | **Not reused.** Replaced by independently authored, safe educational HTML awareness modules in the Captive Portal Awareness Lab. |
| `data/wifiphisher-mac-prefixes` & `macmatcher.py` | Original flat OUI file + lookup class | **Independently developed** OUI vendor resolver (`utils/oui_lookup.py`) using a clean curated built-in OUI table (and optional user-importable IEEE OUI CSV/TXT). |
| Passive AP discovery concept (`recon.py`) | Scapy 2.4 GHz beacon sniffer | **Independently developed** passive scanner abstraction (`wireless/providers/`) supporting `nmcli`, `iw`, and `MockWirelessProvider` with full normalization. |
| Rogue AP Detection, Risk Scoring, Traffic Analytics, SQLite ORM, PySide6 UI, PDF/Excel/CSV Reporting, Authorization Gate | **Not present** in Wifiphisher | **100% independently designed and implemented** for M WiFi Security Lab. |
