# M WiFi Security Lab

**Wireless Security Auditing & Monitoring Platform**  
*Powered by M Designs*

---

## Overview

**M WiFi Security Lab** is a modern, independent Python/PySide6 desktop application designed for **authorized wireless security auditing, defensive passive monitoring, rogue access point detection, security posture assessment, and isolated cybersecurity awareness training**.

Built from a comprehensive Reverse Engineering & Analysis (REA) of `wifiphisher`, M WiFi Security Lab replaces offensive red-team mechanics with a clean-room, **defensive-by-design** layered architecture.

## Key Modules

1. **Security Operations Dashboard:** Live KPI cards (total networks, unique APs, WPA2, WPA3, open networks, suspicious APs, devices, alerts), real-time PyQtGraph protocol and channel congestion charts, and recent audit activities.
2. **Wi-Fi Network Scanner:** Authorized passive discovery (via Linux `nmcli`, `iw`, or built-in hardware-free Mock Provider) with search, protocol filtering, sorting, and CSV export. Never auto-connects.
3. **Rogue Access Point Detection:** Passive detection of duplicate SSIDs, unexpected BSSIDs, encryption downgrades, suspicious RSSI jumps, and unlisted APs against an administrator-maintained Approved AP Inventory.
4. **Wireless Security Assessment:** Passive posture evaluation (WPA2/WPA3, open networks, observable WPS, deprecated WEP/WPA/TKIP, channel congestion, hidden SSIDs) with 0–100 risk scoring, passive-evidence caveats, and actionable mitigations.
5. **Captive Portal Awareness Lab:** Isolated `127.0.0.1` local educational portal with explicit warning banners, URL verification training drills, synthetic-only demonstration forms, and training session reports. Zero credential harvesting.
6. **Wireless Device Monitor:** Passive observed station inventory with OUI vendor resolution, configurable MAC pseudonymization, and automated retention policy purging.
7. **Network Traffic Monitoring:** Aggregate passive traffic statistics, protocol distribution charts, volume graphs, suspicious passive indicators, and CSV export. Zero payload or secret collection.
8. **Audit Reports:** Executive and technical reports exported to **PDF** (ReportLab with embedded charts), **Excel** (OpenPyXL multi-sheet workbook), and **CSV**.

## Quick Start

```bash
pip install -r requirements.txt
python main.py --provider mock
```

On Kali Linux, Ubuntu, or Debian with NetworkManager (`nmcli`):

```bash
python3 main.py --provider auto
```

## Running Automated Tests

```bash
pytest
```

## Documentation

- [Installation Guide](INSTALLATION.md)
- [User Manual](USER_MANUAL.md)
- [Security & Defensive Architecture](SECURITY.md)
- [Build & Deployment Guide](BUILD_AND_DEPLOYMENT.md)
- [REA Overview & Architecture Docs](docs/REA_OVERVIEW.md)
- [Implementation Roadmap](docs/IMPLEMENTATION_ROADMAP.md)
