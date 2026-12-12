# Original Repository Architecture Analysis (`wifiphisher`)

**Analyzed Repository:** `research/wifiphisher/`  
**Entry Points:** `bin/wifiphisher` → `wifiphisher.pywifiphisher:run`

---

## 1. High-Level System Architecture

Wifiphisher is structured around a single central orchestrator class (`WifiphisherEngine` in `wifiphisher/pywifiphisher.py`) that coordinates six major subsystems:

1. **Interface & Operation Mode Subsystem (`opmode.py`, `interfaces.py`):** Discovers wireless cards via `PyRIC` (`nl80211`), evaluates AP/Monitor/Managed capabilities, optionally spawns virtual interfaces (`wfphshr-wlanN`), randomizes MAC addresses, and selects an `OP_MODE` (`0x1`–`0x8`).
2. **Reconnaissance & Selection Subsystem (`recon.py`, `macmatcher.py`, `tui.py`):** Runs a passive Scapy 802.11 sniffer + channel-hopping thread to discover nearby APs and clients, then renders an interactive `curses` TUI for target AP and phishing scenario selection.
3. **SoftAP & Network Stack Subsystem (`accesspoint.py`, `firewall.py`):** Spawns `roguehostapd` (or system `hostapd`), `dnsmasq` (DHCP + DNS hijacking), `ifconfig`/`route` interface configuration, `sysctl` IP forwarding, and `iptables` NAT/DNAT rules.
4. **Extension Manager Subsystem (`extensions.py`, `wifiphisher/extensions/*.py`):** Dynamically imports extension classes via `importlib`, passes every sniffed 802.11 frame to `get_packet(pkt)`, aggregates crafted frames per channel, and broadcasts them over a raw `L2Socket` while hopping channels.
5. **Captive Portal / MITM Subsystem (`phishinghttp.py`, `phishingpage.py`, `uimethods.py`, `sniffer.py`, `victim.py`):** Either runs a Tornado HTTP (8080) + HTTPS (443, redirecting to HTTP) captive portal with AJAX `/backend/` hooks into extensions, OR (with `-mI`) runs a Scapy clear-text credential sniffer (`sniffer.py`) on the Internet-facing interface.
6. **Runtime TUI Loop (`tui.py`):** Displays live extension logs, HTTP requests from `/tmp/wifiphisher-http-requests.txt`, and connected DHCP victims from `/var/lib/misc/dnsmasq.leases`.

### Original Wifiphisher Architecture Diagram

```mermaid
flowchart TD
    CLI["CLI Entry Point (bin/wifiphisher -> pywifiphisher.py:run)"]
    ENG["WifiphisherEngine (Central Orchestrator)"]

    subgraph HW["Interface & OS Control Layer"]
        OP["OpMode (OP_MODE 0x1-0x8)"]
        NM["NetworkManager (PyRIC / nl80211 / nmcli)"]
        FW["Fw (iptables NAT / DNAT)"]
        KILL["kill_interfering_procs (SIGKILL / service stop)"]
    end

    subgraph RECON["Reconnaissance & TUI Layer"]
        APF["AccessPointFinder (Scapy 802.11 Sniffer + Channel Hopper)"]
        MAC["MACMatcher (wifiphisher-mac-prefixes)"]
        TUI["Curses TUI (TuiApSel, TuiTemplateSelection, TuiMain)"]
    end

    subgraph APSTACK["SoftAP & DHCP/DNS Layer"]
        AP["AccessPoint Singleton (roguehostapd / hostapd)"]
        DNS["dnsmasq (DHCP + DNS Hijack)"]
        VIC["Victims Singleton (dnsmasq.leases + OS Fingerprint)"]
    end

    subgraph EXT["Extension Manager (3 Daemon Threads)"]
        EM["ExtensionManager (Listen, Send, ChannelHop)"]
        E1["deauth.py"]
        E2["knownbeacons.py"]
        E3["lure10.py"]
        E4["wpspbc.py"]
        E5["handshakeverify.py (cowpatty)"]
        E6["roguehostapdinfo.py"]
    end

    subgraph WEB["Captive Portal / MITM Layer"]
        TM["TemplateManager & PhishingTemplate (config.ini + HTML)"]
        HTTP["Tornado HTTP/HTTPS Server (phishinghttp.py)"]
        SNF["Sniffer (sniffer.py - net-creds port)"]
    end

    CLI --> ENG
    ENG --> OP
    ENG --> NM
    ENG --> KILL
    ENG --> FW
    ENG --> TUI
    TUI --> APF
    TUI --> MAC
    APF --> NM
    ENG --> AP
    AP --> DNS
    AP --> VIC
    ENG --> EM
    EM --> E1 & E2 & E3 & E4 & E5 & E6
    ENG --> TM
    ENG --> HTTP
    ENG --> SNF
    HTTP --> TM
    HTTP --> EM
    HTTP --> VIC
```

---

## 2. Execution Lifecycle

```mermaid
sequenceDiagram
    participant User
    participant Engine as WifiphisherEngine
    participant OpMode as OpMode / NetworkManager
    participant Recon as TuiApSel / AccessPointFinder
    participant AP as AccessPoint / Fw
    participant EM as ExtensionManager
    participant Web as Tornado / Sniffer
    participant TUI as TuiMain

    User->>Engine: Launch wifiphisher (requires root)
    Engine->>Engine: Check geteuid() == 0, set_channel_range(), parse_args()
    Engine->>OpMode: initialize(args) & set_opmode()
    OpMode->>OpMode: Detect PHYs, add VIF if 1 card, validate interfaces, randomize MAC
    Engine->>Engine: kill_interfering_procs() unless -iI or -kN
    Engine->>AP: Configure iptables (NAT or redirect_requests_localhost)
    alt --essid not provided
        Engine->>Recon: Start monitor sniffer + channel hopper (2.4 GHz)
        User->>Recon: Select target AP via curses TUI
        Recon-->>Engine: Target ESSID, BSSID, Channel, Encryption
    end
    Engine->>User: Select phishing template (TuiTemplateSelection)
    Engine->>AP: Start roguehostapd/hostapd & dnsmasq
    alt Extensions enabled
        Engine->>EM: init_extensions(shared_data) & start_extensions()
    end
    alt No Internet sharing
        Engine->>Web: Start Tornado HTTP (8080) & HTTPS (443) daemon thread
    else Internet sharing + -mI
        Engine->>Web: Start Scapy credential Sniffer daemon thread
    end
    Engine->>TUI: Enter curses TuiMain loop
    User->>TUI: Press Ctrl+C / Quit
    Engine->>Engine: stop() -> shutdown EM, AP, NM, TemplateManager, Fw -> sys.exit(0)
```

---

## 3. Concurrency & Threading Model

Wifiphisher relies on Python `threading.Thread` (no `multiprocessing`, no async coordinator between layers) with shared mutable state and minimal locking:

| Thread / Process | Created In | Role | Synchronization Mechanism |
|---|---|---|---|
| **Main Thread** | `pywifiphisher.py` | Runs `curses.wrapper` TUI loops and lifecycle teardown | `KeyboardInterrupt` / `curses` key polling |
| `AccessPointFinder._sniff_packets_thread` | `recon.py` | Calls `dot11.sniff(count=1)` in a `while` loop | Unsynchronized boolean `self._should_continue`; unsynchronized list mutations |
| `AccessPointFinder._channel_hop_thread` | `recon.py` | Iterates `ALL_2G_CHANNELS` every 3s via `pyw.chset` | `self._should_continue` |
| `ExtensionManager._listen_thread` | `extensions.py` | Continuous `dot11.sniff` feeding `_process_packet` | Unsynchronized reassignment of `self._packets_to_send` |
| `ExtensionManager._send_thread` | `extensions.py` | Tight loop transmitting `self._packets_to_send` over `L2Socket` | No lock; `time.sleep(1)` is placed *outside* the `while` loop (CPU spin!) |
| `ExtensionManager._channelhop_thread` | `extensions.py` | Closes/reopens `L2Socket` and calls `set_interface_channel` every 3s | No lock around `self._socket` shared with `_send_thread` |
| `webserver` (daemon) | `pywifiphisher.py` | Runs Tornado `IOLoop` on `10.0.0.1:8080` and `:443` | Global module variables (`phishinghttp.creds`, `terminate`, `template`) |
| `pktSniffer` (daemon) | `pywifiphisher.py` | Runs `scapy.all.sniff` on `internet_interface` | Appends to `/tmp/wifiphisher-credentials.txt` and `/tmp/wifiphisher-http-requests.txt` |
| **External Subprocesses** | `accesspoint.py`, `wpspbc.py`, `handshakeverify.py` | `dnsmasq`, `hostapd`, `wpa_supplicant`, `cowpatty`, `iptables`, `nmcli` | `subprocess.Popen` / `pkill` |

---

## 4. Operation Modes (`OP_MODE1` – `OP_MODE8`)

Note a **documentation vs. code discrepancy**: `docs/opmodes.rst` documents 10 modes (`0x01`–`0x10`), whereas `wifiphisher/common/constants.py` and `opmode.py` actually implement **8 modes (`0x1`–`0x8`)**:

| Code Mode | Hardware Configuration | AP | Extensions | Freq Hopping | Internet Sharing | WPS Assoc |
|---|---|---|---|---|---|---|
| `OP_MODE1` (`0x1`) | 2 cards (AP + Monitor) | Yes | Yes | Yes | No | No |
| `OP_MODE2` (`0x2`) | 3 cards (AP + Monitor + Internet) | Yes | Yes | Yes | Yes | No |
| `OP_MODE3` (`0x3`) | 2 cards (AP + Internet, `-nE`) | Yes | No | No | Yes | No |
| `OP_MODE4` (`0x4`) | 1 card (AP only, `-nE`) | Yes | No | No | No | No |
| `OP_MODE5` (`0x5`) | 1 card w/ VIF (AP + Monitor) | Yes | Yes | No | No | No |
| `OP_MODE6` (`0x6`) | 2 cards (1 w/ VIF + Internet) | Yes | Yes | No | Yes | No |
| `OP_MODE7` (`0x7`) | 3 cards (AP + Monitor + WPS Managed) | Yes | Yes | Yes | No | Yes |
| `OP_MODE8` (`0x8`) | 2 cards (1 w/ VIF + WPS Managed) | Yes | Yes | No | No | Yes |

---

## 5. Architectural Lessons for M WiFi Security Lab

| Wifiphisher Architectural Trait | Problem Identified | M WiFi Security Lab Design Decision |
|---|---|---|
| Single `WifiphisherEngine` god-class | Hard to test, tight coupling between UI, CLI, and hardware | Strict layered architecture (`presentation/`, `application/`, `services/`, `wireless/`, `security/`, `database/`, `repositories/`, `reporting/`) with Dependency Injection |
| `curses` TUI coupled to backend polling | Cannot support rich charts, multi-view workflows, or modern UX | Decoupled PySide6 desktop GUI communicating with background worker services via Qt signals/slots |
| Global mutable state & Singletons (`AccessPoint`, `Victims`) | Race conditions, brittle unit tests, state leakage | Stateless/scoped services backed by SQLite + SQLAlchemy repositories |
| Unsynchronized socket/packet threads | Race conditions, tight CPU spin loop in `_send` | Structured worker lifecycle with `QThread`/thread-safe queues and mockable hardware providers |
| Destructive OS takeover (`SIGKILL`, `iptables -F`) | Breaks host networking; unsafe for auditing | Non-disruptive passive scanning via NetworkManager (`nmcli`/DBus) and Linux wireless utilities (`iw`), with zero host firewall tampering |
