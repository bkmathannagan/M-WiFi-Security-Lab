# Dependency & System Requirements Analysis

This document analyzes all Python packages, C/system libraries, external Linux binaries, and hardware/OS requirements of `wifiphisher`, and contrasts them with the clean, modern dependency stack of **M WiFi Security Lab**.

---

## 1. Original Repository (`wifiphisher`) Dependencies

### 1.1 Declared Python Dependencies (`setup.py`)

| Package | Version / Source | Usage in `wifiphisher` | Maintenance / Compatibility Notes |
|---|---|---|---|
| `scapy` | Unpinned | 802.11 packet sniffing (`recon.py`, `extensions.py`), frame crafting (`deauth.py`, `knownbeacons.py`, `lure10.py`), L2/L3 MITM sniffing (`sniffer.py`) | Heavy dependency; `sniffer.py` uses `from scapy.all import *` and Python 2 idioms. |
| `tornado` | `>=5.0.0` | Embedded HTTP/HTTPS captive portal web server (`phishinghttp.py`) | Uses `tornado.platform.asyncio.AnyThreadEventLoopPolicy()`, deprecated/removed in Tornado 6.2+ / Python 3.12+. |
| `roguehostapd` | GitHub tarball (`dependency_links`, `1.9.0`) | Patched C/Python wrapper around `hostapd` enabling KARMA & WPS PBC | Requires compiling C code against `libnl-3-dev`, `libnl-genl-3-dev`, `libssl-dev`. `dependency_links` is unsupported in modern `pip`. |
| `pyric` | GitHub fork (`sophron/pyric`, `0.5.0`) | Netlink (`nl80211`) wireless card enumeration, mode switching, channel setting, VIF creation | Unmaintained fork; fails on modern Python 3.11+ / newer kernels without patches. |
| `pbkdf2` | Unpinned | Listed in `INSTALL_REQUIRES` (legacy WPA PMK derivation before switching to `cowpatty`) | Unused in current `handshakeverify.py` (dead dependency). |

### 1.2 Undeclared Python Dependencies (Found in Source Code)

| Package | Where Imported | Impact |
|---|---|---|
| `six` | `wifiphisher/pywifiphisher.py` (`from six.moves import range, input`) | Missing from `INSTALL_REQUIRES`; causes `ModuleNotFoundError` in clean virtualenvs. |
| `mock` | `tests/test_deauth.py`, `test_extensions.py`, `test_interfaces.py`, `test_lure10.py` | External PyPI `mock` used instead of stdlib `unittest.mock`; not listed in `.travis.yml` or `setup.py`. |

### 1.3 System C Libraries & Build Requirements (`setup.py`)

`setup.py` runs live C compilation tests using `distutils.ccompiler` before `setup()` executes:
- `libnl-3-dev` & `libnl-genl-3-dev` (headers in `/usr/include/libnl3`) — required to compile `roguehostapd`.
- `libssl-dev` (headers in `/usr/include/openssl`) — required to compile `roguehostapd`.
- **Critical Python 3.12+ Breakage:** `distutils` was removed from the Python standard library in Python 3.12 (PEP 632), making `setup.py` completely non-executable on modern Debian/Ubuntu/Kali installations.

### 1.4 External Linux Binaries & System Services

| Binary / Utility | Used By | Purpose |
|---|---|---|
| `dnsmasq` (`/usr/sbin/dnsmasq`) | `setup.py`, `accesspoint.py` | DHCP server and DNS spoofing (`address=/#/10.0.0.1`) |
| `hostapd` | `accesspoint.py` (`--force-hostapd`) | Fallback SoftAP daemon |
| `iptables` | `firewall.py` | NAT masquerading, HTTP/HTTPS/DNS DNAT, global rule flushing |
| `ifconfig` / `route` (`net-tools`) | `accesspoint.py` | Interface IP/MTU configuration and routing *(deprecated in favor of `iproute2`)* |
| `sysctl` | `pywifiphisher.py` | Mutates `net.ipv4.ip_forward` and `net.ipv4.conf.all.route_localnet` |
| `nmcli` | `interfaces.py` | Queries managed status and sets interfaces unmanaged |
| `service` / `ps` | `pywifiphisher.py`, `wpspbc.py` | Stops `NetworkManager`/`avahi-daemon` and `SIGKILL`s interfering processes |
| `cowpatty` (`/bin/cowpatty`) | `handshakeverify.py` | Verifies WPA/WPA2 PSK against `.pcap` handshake |
| `wpa_supplicant` & `wpa_cli` | `wpspbc.py` | Associates to target AP during WPS PBC exploitation |

### 1.5 Hardware & Privilege Requirements

- **Root privileges mandatory:** `if os.geteuid(): sys.exit('Please run as root')`.
- **Wireless Adapter:** At least one adapter supporting **AP mode + Monitor mode + Packet Injection** with `nl80211` driver support (two adapters required for channel hopping).

---

## 2. M WiFi Security Lab Dependency Stack

M WiFi Security Lab eliminates C compilation fragility, unmaintained forks (`pyric`, `roguehostapd`), deprecated `net-tools`, and offensive binaries (`cowpatty`, `hostapd`, `dnsmasq` hijacking).

### 2.1 Core Python Dependencies (`requirements.txt`)

| Package | Purpose | License |
|---|---|---|
| `PySide6` | Modern cross-platform Qt6 desktop UI framework (dark/light themes, tables, layouts) | LGPL-3.0 |
| `SQLAlchemy` (>=2.0) | Declarative ORM, typed models, session management, migration support | MIT |
| `pyqtgraph` | High-performance real-time charts (signal strength, channel congestion, traffic volume) | MIT |
| `reportlab` | Programmatic PDF audit report generation with tables and embedded charts | BSD |
| `openpyxl` | Multi-sheet Excel (`.xlsx`) audit report export | MIT |
| `pytest` & `pytest-qt` | Automated unit, integration, and UI testing | MIT |

### 2.2 Target OS & Linux Utility Integration

- **Target Operating Systems:** Kali Linux, Ubuntu (22.04+ / 24.04+), Debian (12+).
- **Wireless Discovery Integration (Passive & Non-Disruptive):**
  - **Primary (No root required for standard scans):** `nmcli` (NetworkManager CLI) via safe subprocess wrapper (`nmcli -t -f ... dev wifi list`), cleanly parsing SSID, BSSID, channel, frequency, signal, security, and RSN/WPA3 flags.
  - **Secondary (Enhanced passive metrics):** `iw` (`iw dev <iface> scan` / `iw dev` / `iw list`) for channel/frequency/IE inspection when authorized.
  - **Mock Wireless Provider:** Built-in deterministic mock data provider so the entire application, dashboard, rogue AP detector, risk engine, and test suite run cleanly on **any machine without physical Wi-Fi hardware** (including Windows/macOS dev environments and CI pipelines).
- **Captive Portal Awareness Lab:** Pure Python `http.server` / local isolated sandbox bound strictly to `127.0.0.1` (loopback only), requiring zero `iptables`, `dnsmasq`, or `hostapd` modifications.
