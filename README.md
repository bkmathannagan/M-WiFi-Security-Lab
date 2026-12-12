<div align="center">

# M WiFi Security Lab

### Wireless Security Auditing & Monitoring Platform
**Powered by M Designs**

![Python](https://img.shields.io/badge/Python-3.10%2B-059669?style=for-the-badge&logo=python&logoColor=white)
![PySide6](https://img.shields.io/badge/UI-PySide6%20(Qt6)-1E293B?style=for-the-badge&logo=qt&logoColor=10B981)
![SQLAlchemy](https://img.shields.io/badge/ORM-SQLAlchemy%202.0-0F172A?style=for-the-badge&logo=sqlite&logoColor=FBBF24)
![Platform](https://img.shields.io/badge/OS-Kali%20%7C%20Ubuntu%20%7C%20Debian-059669?style=for-the-badge&logo=linux&logoColor=white)
![Security](https://img.shields.io/badge/Mode-Defensive%20%26%20Passive%20Only-FBBF24?style=for-the-badge)

</div>

---

## Overview

**M WiFi Security Lab** is a modern, independent Python/PySide6 desktop cybersecurity application built for **authorized wireless security auditing, passive network and device monitoring, defensive rogue access point detection, security posture assessment, and isolated cybersecurity awareness training**.

Designed from a comprehensive Reverse Engineering & Analysis (REA) of `wifiphisher`, M WiFi Security Lab replaces offensive red-team mechanics with a clean-room, **defensive-by-design** layered architecture and a normalized 12-table SQLite database.

---

## Screenshots

### Security Operations Dashboard
Live KPI cards (Wi-Fi networks, unique APs, WPA2/WPA3/Open counts, suspicious APs, devices, alerts), real-time PyQtGraph protocol distribution & channel congestion charts, and recent audit activity logs.

![M WiFi Security Lab — Security Operations Dashboard](docs/screenshots/dashboard.png)

### Authorized Passive Wi-Fi Network Scanner
Read-only passive discovery with live search, protocol filtering, sortable columns, color-coded security/rogue indicators, OUI vendor identification, and one-click CSV export.

![M WiFi Security Lab — Wi-Fi Network Scanner](docs/screenshots/wifi_scanner.jpg)

---

## Core Modules

| # | Module | Key Capabilities |
|---|---|---|
| **1** | **Security Operations Dashboard** | 8 live KPI cards, real-time PyQtGraph Security Protocol & Channel Congestion charts, recent audit logs, Dark/Light themes, Notification Center |
| **2** | **Wi-Fi Network Scanner** | Authorized passive discovery (`nmcli`, `iw`, or hardware-free Mock Provider), SSID/BSSID/Channel/Freq/Signal/Encryption/Protocol/Timestamps, search, filter, sort, CSV export |
| **3** | **Rogue Access Point Detection** | Passive detection of duplicate SSIDs, unexpected BSSIDs, encryption downgrades, RSSI anomalies, and unlisted APs against an administrator-maintained **Approved AP Inventory** |
| **4** | **Wireless Security Assessment** | Evaluates WPA2/WPA3, Open networks, observable WPS, deprecated WEP/WPA/TKIP, channel congestion, and hidden SSIDs; generates 0–100 risk score, explanations, and mitigations |
| **5** | **Captive Portal Awareness Lab** | Isolated `127.0.0.1` local educational portal with explicit warning banners, URL verification training drills, synthetic-only (`DEMO-`) inputs, and training session reports |
| **6** | **Wireless Device Monitor** | Passive observed station inventory with OUI vendor lookup, configurable SHA-256 MAC pseudonymization, and automated retention policy expiration/purging |
| **7** | **Network Traffic Monitoring** | Defensive aggregate packet/byte statistics, protocol distribution & volume graphs, suspicious passive indicators, and CSV export |
| **8** | **Audit Reports** | Professional executive & technical audit reports exported to **PDF** (ReportLab with embedded charts), **Excel (`.xlsx`)** (OpenPyXL 4-sheet workbook), and **CSV** |

---

## Defensive Security & Safety Guardrails

M WiFi Security Lab enforces strict defensive boundaries in code and architecture:

- **Mandatory Authorization Gate:** Every audit session requires explicit auditor confirmation, scope description, and authorization reference persisted to SQLite.
- **Zero Disruption:** No deauthentication, disassociation, RF jamming, or DoS functionality.
- **No Rogue AP / MITM:** No `hostapd`, `roguehostapd`, `dnsmasq` hijacking, or automatic connection to discovered networks.
- **Zero Credential Harvesting:** The Captive Portal Awareness Lab binds strictly to `127.0.0.1` and never stores, logs, or transmits real passwords.
- **Honest Passive Evidence:** All assessment findings are explicitly labeled `Passive Observation` and never claim unproven exploitability.
- **Privacy Minimization:** Configurable device MAC pseudonymization and automated data retention purging.

---

## Technology Stack

- **Desktop UI:** Python 3, PySide6 (Qt6), PyQtGraph
- **Database & ORM:** SQLite (WAL mode, FK enforcement), SQLAlchemy 2.0 with versioned migrations
- **Reporting:** ReportLab (PDF + vector charts), OpenPyXL (Excel), CSV
- **Linux Wireless Integration:** NetworkManager (`nmcli`), `iw`, plus built-in `MockWirelessProvider` for hardware-free labs & CI
- **Testing:** `pytest` (20 automated unit, integration, and offscreen GUI smoke tests)

---

## Architecture

```text
M WiFi Security Lab/
├── main.py                  # Desktop application entry point
├── presentation/            # PySide6 MainWindow, Dark/Light QSS themes, dialogs & 8 module views
├── application/             # Dependency Injection container (ServiceContainer)
├── services/                # Audit, Scanner, Awareness Lab, and Device/Traffic services
├── wireless/                # Passive providers (nmcli, iw, mock), parsers & normalizer
├── security/                # AuthorizationGuard, RogueAPDetector, WirelessRiskAssessor
├── database/                # SQLite engine & versioned migration runner
├── models/                  # SQLAlchemy 2.0 ORM entities (12 normalized tables)
├── repositories/            # Clean data-access repositories
├── reporting/               # PDF (ReportLab), Excel (OpenPyXL), and CSV generators
├── utils/                   # Logging, OUI vendor lookup, RF/MAC validators
├── tests/                   # Automated pytest suite (hardware-free)
└── docs/                    # Complete REA documentation & Mermaid architecture/ER diagrams
```

---

## Quick Start

### 1. Install Dependencies

```bash
git clone https://github.com/bkmathannagan/M-WiFi-Security-Lab.git
cd M-WiFi-Security-Lab
python3 -m venv .venv
source .venv/bin/activate      # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Launch the Application

**Hardware-Free Lab / Demo Mode (Linux, Windows, macOS):**
```bash
python main.py --provider mock
```

**Live Passive Mode (Kali Linux, Ubuntu, Debian with NetworkManager / `iw`):**
```bash
python3 main.py --provider auto
```

### 3. Run Automated Tests

```bash
pytest
```

---

## Documentation

| Document | Description |
|---|---|
| [INSTALLATION.md](INSTALLATION.md) | Linux/Python setup and prerequisite packages |
| [USER_MANUAL.md](USER_MANUAL.md) | Step-by-step walkthrough of all 8 modules |
| [SECURITY.md](SECURITY.md) | Defensive architecture, safety guardrails, and privacy controls |
| [BUILD_AND_DEPLOYMENT.md](BUILD_AND_DEPLOYMENT.md) | PyInstaller packaging, `.desktop` integration, and DB backups |
| [docs/REA_OVERVIEW.md](docs/REA_OVERVIEW.md) | Reverse Engineering & Analysis (REA) executive summary |
| [docs/ORIGINAL_ARCHITECTURE.md](docs/ORIGINAL_ARCHITECTURE.md) | Original `wifiphisher` architecture & Mermaid diagrams |
| [docs/DATABASE_ANALYSIS.md](docs/DATABASE_ANALYSIS.md) | 12-table normalized SQLite schema & ER diagram |
| [docs/IMPLEMENTATION_ROADMAP.md](docs/IMPLEMENTATION_ROADMAP.md) | New layered architecture diagram & 10-phase roadmap |

---

<div align="center">
  <sub><strong>M WiFi Security Lab</strong> — Powered by <strong>M Designs</strong> | Authorized Defensive Wireless Security Auditing</sub>
</div>
