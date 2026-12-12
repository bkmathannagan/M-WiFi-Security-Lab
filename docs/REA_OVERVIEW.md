# Reverse Engineering & Analysis (REA) Overview

**Project:** M WiFi Security Lab — *Wireless Security Auditing & Monitoring Platform*  
**Brand:** Powered by M Designs  
**Analyzed Repository:** [wifiphisher/wifiphisher](https://github.com/wifiphisher/wifiphisher) (Cloned read-only to `research/wifiphisher`)  
**Analyzed Commit:** `4ae3365` (*Add sniffer module (#1560)*) | **Reported Version:** `1.4` / `1.4GIT`  
**Original License:** GNU General Public License v3.0 (GPL-3.0)

---

## 1. Executive Summary

This document summarizes the Reverse Engineering and Analysis (REA) of the open-source **Wifiphisher** repository. Wifiphisher is a Linux-based, terminal-driven rogue Access Point (AP) and wireless social-engineering framework originally written for red-team engagements and penetration testing. It automates man-in-the-middle (MITM) positioning against 802.11 wireless clients (via Evil Twin, KARMA, Known Beacons, Lure10, and continuous deauthentication/disassociation) and serves customizable captive-portal phishing scenarios or clear-text credential sniffers to connected clients.

The purpose of this REA is to study Wifiphisher's architecture, wireless interface management, passive reconnaissance, extension model, data structures, and operational limitations in order to design **M WiFi Security Lab** — an **independent, defensive, modern PySide6 desktop application** focused strictly on authorized wireless security auditing, passive monitoring, rogue AP detection, security posture assessment, and isolated captive-portal awareness training.

> [!IMPORTANT]
> **Strict Defensive Boundary & Clean-Room Implementation:**  
> M WiFi Security Lab does **not** copy GPL-3.0 code from Wifiphisher and intentionally excludes all offensive capabilities (deauthentication/DoS, rogue AP / KARMA / Evil Twin / Lure10 / Known Beacons broadcasting, credential harvesting, MITM traffic interception, and malware payload delivery). All components of M WiFi Security Lab will be developed independently under a clean layered architecture.

---

## 2. Repository Snapshot & Structure

| Metric | Value |
|---|---|
| **Repository URL** | `https://github.com/wifiphisher/wifiphisher` |
| **Local Research Path** | `research/wifiphisher/` (unmodified, read-only) |
| **Primary Language** | Python 3 (with legacy Python 2 artifacts) |
| **User Interface** | CLI (`argparse`) + `curses`-based Terminal User Interface (TUI) |
| **Entry Points** | `bin/wifiphisher` and `wifiphisher.pywifiphisher:run` (`console_scripts`) |
| **Core Python Modules** | `pywifiphisher.py` + 15 modules in `wifiphisher/common/` |
| **Extensions** | 6 loadable modules in `wifiphisher/extensions/` |
| **Bundled Templates** | 4 captive-portal scenarios in `wifiphisher/data/phishing-pages/` |
| **Static Data Files** | 3 flat text files (`mac-prefixes`, `os-initial-requests`, `known-open-wlans`) + self-signed `server.pem` |
| **Automated Tests** | 5 `unittest`-based test files in `tests/` (1 entirely skipped via `pytestmark`) |
| **Target OS** | Kali Linux (primary), Ubuntu, Debian, Arch Linux |

### Directory Layout of `research/wifiphisher`

```text
research/wifiphisher/
├── bin/
│   └── wifiphisher                    # Wrapper script invoking wifiphisher.pywifiphisher:run
├── docs/                              # Sphinx RST documentation (index, opmodes, extensions, faq, custom_phishing_scenario)
├── tests/                             # Unit tests (deauth, extensions, interfaces, lure10, victims)
├── wifiphisher/
│   ├── __init__.py
│   ├── pywifiphisher.py               # Main CLI parser & WifiphisherEngine orchestrator (790 LOC)
│   ├── common/
│   │   ├── accesspoint.py             # SoftAP wrapper (roguehostapd / hostapd) + dnsmasq + ifconfig/route
│   │   ├── constants.py               # Global constants, ports, subnets, regexes, logging config
│   │   ├── extensions.py              # ExtensionManager: dynamic loader, Scapy sniffer/injector, channel hopper
│   │   ├── firewall.py                # iptables NAT & HTTP/HTTPS/DNS DNAT wrapper
│   │   ├── globals.py                 # Mutable global 2.4 GHz channel list
│   │   ├── interfaces.py              # NetworkManager & NetworkAdapter (PyRIC / nl80211 / nmcli)
│   │   ├── macmatcher.py              # IEEE OUI vendor & logo lookup from flat file
│   │   ├── opmode.py                  # Operation Mode (OP_MODE1–OP_MODE8) hardware allocation & arg validation
│   │   ├── phishinghttp.py            # Tornado HTTP/HTTPS captive portal & AJAX /backend/ server
│   │   ├── phishingpage.py            # TemplateManager & PhishingTemplate INI/HTML loader
│   │   ├── recon.py                   # Passive 802.11 Beacon/ProbeResp/Client scanner (Scapy)
│   │   ├── sniffer.py                 # MITM clear-text credential sniffer (ported from net-creds, 948 LOC)
│   │   ├── tui.py                     # Curses TUI screens (AP selection, template selection, main monitor)
│   │   ├── uimethods.py               # Tornado template UI method decorator
│   │   ├── utilities.py               # Subprocess command execution helper
│   │   └── victim.py                  # Victims singleton tracking DHCP leases, vendor, and OS fingerprinting
│   ├── extensions/
│   │   ├── deauth.py                  # 802.11 Deauthentication & Disassociation frame crafter
│   │   ├── handshakeverify.py         # WPA/WPA2 PSK verification via cowpatty against pcap
│   │   ├── knownbeacons.py            # Known Beacons SSID broadcast attack
│   │   ├── lure10.py                  # Windows Location Service BSSID spoofing attack
│   │   ├── roguehostapdinfo.py        # Polls roguehostapd for Evil Twin / KARMA / Known Beacons associations
│   │   └── wpspbc.py                  # Monitors WPS Push-Button Configuration IE & auto-associates via wpa_supplicant
│   └── data/
│       ├── cert/server.pem            # Hardcoded self-signed TLS certificate & private key
│       ├── locs/                      # Lure10 captured area BSSID files
│       ├── phishing-pages/            # firmware-upgrade, oauth-login, plugin_update, wifi_connect
│       ├── wifiphisher-known-open-wlans
│       ├── wifiphisher-mac-prefixes   # ~23,800 IEEE OUI entries
│       └── wifiphisher-os-initial-requests
├── CHANGELOG
├── LICENSE.txt                        # GNU GPL v3.0
├── MANIFEST.in
├── README.md
└── setup.py                           # Setuptools installer with C compiler checks for libnl3 & OpenSSL
```

---

## 3. Key Findings Summary

1. **Tightly Coupled Monolithic Orchestration:** `WifiphisherEngine.start()` in `pywifiphisher.py` spans ~400 lines, directly mixing CLI argument parsing, process killing (`SIGKILL` to `NetworkManager`, `wpa_supplicant`, `avahi-daemon`, etc.), `iptables` mutation, `curses` TUI control, `hostapd`/`dnsmasq` orchestration, and global mutable state (`APs`, `args`, `phishinghttp.creds`).
2. **2.4 GHz-Only Passive Reconnaissance:** `recon.py` extracts 802.11 beacon frames via Scapy on channels 1–13/14 only. It lacks 5 GHz / 6 GHz support, WPA3/SAE detection, structured persistence, and historical trend tracking.
3. **No Persistent Database:** Wifiphisher has no relational database. State lives in process memory, ephemeral `/tmp/` text files (`wifiphisher-http-requests.txt`, `wifiphisher-credentials.txt`, `dnsmasq.conf`), and static pipe-delimited lookup files.
4. **Severe Technical Debt & Bitrot:** `setup.py` relies on `distutils` (removed in Python 3.12) and `dependency_links` (removed in modern `pip`). Multiple source files contain Python 2/3 port bugs (e.g., `eval(input(...))`, `base64.decodestring`, `str.encode('hex')`, `bytes` vs `str` mismatches in `wpspbc.py` and `sniffer.py`), and `test_interfaces.py` is completely skipped.
5. **Offensive Design & System Disruption:** By design, Wifiphisher requires `root`, kills host networking services, flushes all `iptables` rules on exit (`iptables -F`), broadcasts rogue wireless frames, and harvests credentials.

---

## 4. REA Documentation Index

| Document | Focus Area |
|---|---|
| [REA_OVERVIEW.md](REA_OVERVIEW.md) | Executive summary, repository snapshot, and key findings |
| [ORIGINAL_ARCHITECTURE.md](ORIGINAL_ARCHITECTURE.md) | Wifiphisher lifecycle, threading model, OPMODEs, and Mermaid architecture diagram |
| [MODULE_ANALYSIS.md](MODULE_ANALYSIS.md) | Deep-dive analysis of all 16 core modules, 6 extensions, and 4 templates |
| [DEPENDENCY_ANALYSIS.md](DEPENDENCY_ANALYSIS.md) | Python packages, C libraries, Linux binaries, and hardware/OS requirements |
| [DATABASE_ANALYSIS.md](DATABASE_ANALYSIS.md) | Wifiphisher flat-file storage vs. M WiFi Security Lab normalized SQLite schema + ER diagram |
| [SECURITY_ANALYSIS.md](SECURITY_ANALYSIS.md) | Security vulnerabilities, technical limitations, defensive boundaries, and GPL-3.0 compliance |
| [FEATURE_COMPARISON.md](FEATURE_COMPARISON.md) | Feature-by-feature mapping and provenance matrix (Original vs. Independent) |
| [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md) | New layered architecture diagram, 10-phase roadmap, and testing strategy |
