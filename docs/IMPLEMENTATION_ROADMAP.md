# Implementation Roadmap & New Application Architecture

**Application:** M WiFi Security Lab — *Wireless Security Auditing & Monitoring Platform*  
**Brand:** Powered by M Designs  
**Target OS:** Kali Linux, Ubuntu, Debian (with cross-platform Mock Mode for development & CI)

---

## 1. New Layered Software Architecture

M WiFi Security Lab strictly separates the **PySide6 Desktop UI** from the **Analysis Engine**, **Wireless Providers**, **Database Layer**, and **Reporting Engine** using Dependency Injection (`application/container.py`).

### New Application Architecture Diagram

```mermaid
flowchart TD
    subgraph PRES["Presentation Layer (presentation/)"]
        MW["MainWindow (Sidebar, Theme Manager, Notification Center)"]
        AUTH["AuthorizationDialog (Mandatory Pre-Audit Gate)"]
        V1["DashboardView (KPI Cards + PyQtGraph Charts)"]
        V2["ScannerView (Filter/Sort Table + CSV Export)"]
        V3["RogueAPView (Alerts + Approved AP Inventory)"]
        V4["AssessmentView (Risk Score + Findings + Mitigations)"]
        V5["PortalLabView (Isolated 127.0.0.1 Awareness Lab)"]
        V6["DeviceMonitorView (Passive Devices + Retention)"]
        V7["TrafficMonitorView (Aggregate Stats + Volume Graphs)"]
        V8["ReportsView (PDF / Excel / CSV Generator)"]
        V9["SettingsView & AboutView"]
    end

    subgraph APP["Application Layer (application/)"]
        DI["ServiceContainer (Dependency Injection)"]
        CTRL["AuditSessionController & Background Workers (QThread)"]
    end

    subgraph SVC["Services & Domain Engines (services/ & security/)"]
        S_SCAN["WirelessScannerService"]
        S_ROGUE["RogueAPDetectionEngine (security/rogue_detector.py)"]
        S_RISK["SecurityAssessmentEngine (security/risk_assessor.py)"]
        S_LAB["AwarenessPortalService (127.0.0.1 Local Sandbox)"]
        S_DEV["DeviceMonitorService (Privacy & Retention)"]
        S_TRAF["TrafficMonitorService (Aggregate Passive Stats)"]
        S_SET["Settings & ActivityLog Service"]
    end

    subgraph WIRE["Wireless Abstraction Layer (wireless/)"]
        PROV["BaseWirelessProvider (Interface)"]
        NM["NetworkManagerProvider (nmcli)"]
        IW["LinuxIwProvider (iw)"]
        MOCK["MockWirelessProvider (Hardware-Free Test Data)"]
        NORM["WirelessDataNormalizer & OUILookup"]
    end

    subgraph DATA["Persistence Layer (repositories/, models/, database/)"]
        REPO["Repositories (Session, Network, AP, ApprovedAP, Device, Finding, Alert, Report, Settings, Log)"]
        ORM["SQLAlchemy 2.0 Models (12 Normalized Tables)"]
        DB["SQLite Engine + Migrations (WAL Mode, FK Enforcement)"]
    end

    subgraph REP["Reporting Layer (reporting/)"]
        PDF["PDFReportGenerator (ReportLab)"]
        XLS["ExcelReportGenerator (OpenPyXL)"]
        CSV["CSVReportGenerator"]
    end

    MW --> AUTH & V1 & V2 & V3 & V4 & V5 & V6 & V7 & V8 & V9
    PRES --> APP
    DI --> CTRL
    CTRL --> S_SCAN & S_ROGUE & S_RISK & S_LAB & S_DEV & S_TRAF & S_SET
    S_SCAN --> PROV
    PROV --> NM & IW & MOCK
    PROV --> NORM
    S_SCAN & S_ROGUE & S_RISK & S_LAB & S_DEV & S_TRAF & S_SET --> REPO
    REPO --> ORM --> DB
    V8 --> PDF & XLS & CSV
    PDF & XLS & CSV --> REPO
```

### Target Project Directory Structure

```text
M WiFi Security Lab/
├── main.py                            # Application entry point
├── requirements.txt                   # Pinned Python dependencies
├── pytest.ini                         # Pytest configuration
├── presentation/                      # PySide6 UI (views, widgets, themes, dialogs)
├── application/                       # DI container, session controller, QThread workers
├── services/                          # Orchestration services (scanner, lab, devices, traffic, settings)
├── wireless/                          # Provider interface, nmcli/iw parsers, mock provider, normalizer
├── security/                          # Authorization guard, rogue AP detector, risk scoring engine
├── database/                          # SQLite engine, session factory, migration runner
├── models/                            # SQLAlchemy 2.0 declarative models (12 tables)
├── repositories/                      # Data access repositories (clean CRUD & queries)
├── reporting/                         # PDF (ReportLab), Excel (OpenPyXL), CSV exporters
├── utils/                             # Logging setup, OUI vendor lookup, validators, helpers
├── tests/                             # Automated pytest suite (unit + integration)
├── docs/                              # REA docs (8 files) + architecture & guides
├── research/wifiphisher/              # Read-only cloned original repo (never modified)
├── README.md
├── INSTALLATION.md
├── USER_MANUAL.md
├── SECURITY.md
└── BUILD_AND_DEPLOYMENT.md
```

---

## 2. 10-Phase Development Plan

Each phase keeps the application executable and verified by automated `pytest` runs before advancing.

| Phase | Milestone | Key Deliverables | Verification Gate |
|---|---|---|---|
| **Phase 1** | **Original Repository REA** *(Completed)* | Read-only clone, full source/module/test inspection | All files inspected |
| **Phase 2** | **Technical Documentation & Architecture Design** *(Completed)* | All 8 `docs/*.md` REA files + Original Architecture, New Architecture, and Database ER Mermaid diagrams | REA docs reviewed and approved |
| **Phase 3** | **Database & Application Foundation** | `requirements.txt`, `utils/` (logging, OUI lookup, validators), `database/` (SQLite + migrations), `models/` (all 12 SQLAlchemy tables), `repositories/`, `application/container.py`, `wireless/` (parsers, normalizer, `MockWirelessProvider`, `NetworkManagerProvider`, `LinuxIwProvider`) | `pytest` passes for DB CRUD, migrations, parsing, normalization, and settings |
| **Phase 4** | **Dashboard & Desktop UI Shell** | PySide6 `MainWindow`, dark/light theme engine (`#059669`, `#0F172A`, `#1E293B`, `#FBBF24`, `#ECFDF5`), sidebar navigation, Authorization Confirmation dialog, Notification Center, Settings & About pages, live Dashboard KPI cards + PyQtGraph charts | Application launches cleanly; theme toggle and authorization gate verified |
| **Phase 5** | **Wi-Fi Network Scanner (Module 2)** | Passive scan worker (`QThread`), SSID/BSSID/Channel/Freq/Signal/Encryption/Protocol/Timestamps table, real-time search/filter/sort, CSV export, strict no-auto-connect guarantee | Scanner unit tests + mock scan end-to-end persistence verified |
| **Phase 6** | **Rogue Access Point Detection (Module 3)** | `security/rogue_detector.py` (duplicate SSID, unexpected BSSID, encryption downgrade, RSSI anomaly, unauthorized AP detection), Approved AP Inventory CRUD UI, Security Alert History & acknowledgement workflow | Rogue AP detection unit tests covering all anomaly rules |
| **Phase 7** | **Wireless Security Assessment (Module 4)** | `security/risk_assessor.py` evaluating WPA2/WPA3, open networks, observable WPS, encryption, channel congestion, visibility; 0–100 risk score, passive-evidence tagging, explanations & mitigations UI | Risk scoring & classification tests pass |
| **Phase 8** | **Captive Portal Awareness Lab + Device & Traffic Monitors (Modules 5, 6, 7)** | Local `127.0.0.1` isolated educational captive portal (warning banners, URL verification training, synthetic-only forms, training session reports); Passive Wireless Device Monitor with configurable retention purge; Aggregate Network Traffic Monitor with PyQtGraph volume/protocol charts | Portal sandbox isolation tests (no credential storage), retention purge tests, traffic stats tests |
| **Phase 9** | **Reporting & Analytics (Module 8)** | `reporting/` generators for **PDF** (ReportLab with summary charts & tables), **Excel** (OpenPyXL multi-sheet workbook), and **CSV**; Reports UI with history & export viewer | Automated tests validate non-empty PDF, valid OpenPyXL workbook sheets, and CSV output |
| **Phase 10** | **Testing, Packaging & Final Documentation** | Full `pytest` regression suite, error-handling edge-case tests, `README.md`, `INSTALLATION.md`, `USER_MANUAL.md`, `SECURITY.md`, `BUILD_AND_DEPLOYMENT.md`, final smoke launch | 100% test suite green; all 14 deliverables verified |

---

## 3. Automated Testing Strategy (`pytest`)

- **Hardware-Free Execution:** All tests run against in-memory SQLite (`sqlite:///:memory:`) and `MockWirelessProvider` fixtures so CI and developer machines without Wi-Fi hardware can execute the full suite.
- **Test Coverage Targets:**
  - `tests/test_database.py` — Schema creation, migrations, foreign keys, CRUD across all 12 tables.
  - `tests/test_wireless_parsing.py` — `nmcli` and `iw` output parsing, channel-to-frequency mapping, security protocol normalization (WEP/WPA/WPA2/WPA3/Open/WPS).
  - `tests/test_rogue_ap_detection.py` — Duplicate SSID, unexpected BSSID, encryption downgrade, signal anomaly, approved AP baseline matching.
  - `tests/test_risk_assessment.py` — Risk score calculation, severity thresholds, channel congestion analysis, passive-evidence disclaimer enforcement.
  - `tests/test_awareness_lab.py` — Loopback-only binding, synthetic data validation, zero real-credential persistence, training report generation.
  - `tests/test_device_and_traffic.py` — OUI vendor lookup, device retention policy expiration, aggregate traffic summaries.
  - `tests/test_reporting.py` — PDF, Excel, and CSV export generation and content verification.
  - `tests/test_settings_and_errors.py` — Settings persistence, authorization gate enforcement, graceful error handling on missing utilities/invalid inputs.

---

## 4. UI Design Palette & Branding Specification

- **Application Name:** M WiFi Security Lab
- **Tagline:** Wireless Security Auditing & Monitoring Platform
- **Brand:** Powered by M Designs
- **Color Palette:**
  - Primary Accent: `#059669` (Emerald Green)
  - Dark Background: `#0F172A` (Slate 900)
  - Dark Surface / Secondary: `#1E293B` (Slate 800)
  - Warning / Highlight Accent: `#FBBF24` (Amber 400)
  - Light Background: `#ECFDF5` (Emerald 50)
