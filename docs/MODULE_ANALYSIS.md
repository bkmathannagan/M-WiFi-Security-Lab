# Module & Extension Analysis (`wifiphisher`)

This document provides a technical breakdown of every Python source module, loadable extension, and captive-portal template in `research/wifiphisher/`.

---

## 1. Entry Points

| File | Symbol | Responsibility |
|---|---|---|
| `bin/wifiphisher` | Script | Checks Python 3, imports `run` from `wifiphisher.pywifiphisher`, adjusts `sys.path`/`cwd`, and executes `run()`. *(Bug: imports `wifiphisher` before updating `sys.path`.)* |
| `setup.py` | `console_scripts` | Registers `wifiphisher = wifiphisher.pywifiphisher:run`. |
| `wifiphisher/pywifiphisher.py` | `run()`, `WifiphisherEngine` | Parses ~34 CLI flags, enforces root (`os.geteuid()`), initializes all managers, runs TUI phases, and handles teardown. *(Note: `parse_args()` is invoked both at module import time on line 229 and again inside `start()` on line 404.)* |

---

## 2. Core Modules (`wifiphisher/common/`)

| Module | Key Classes / Functions | LOC | Summary & Technical Notes |
|---|---|---|---|
| `constants.py` | Global constants, `LOGGING_CONFIG` | 162 | Hardcodes gateway `10.0.0.1`, subnet `10.0.0.0/24`, HTTP port `8080`, HTTPS port `443`, `INTERFERING_PROCS`, regexes (`REGEX_PWD`, `REGEX_UNAME`), and opens `os.devnull` at import time (`DN`). |
| `globals.py` | `ALL_2G_CHANNELS` | 5 | Mutable global channel list (`1..13`, extended to `1..14` if timezone contains `JST`). No 5 GHz or 6 GHz channels. |
| `opmode.py` | `OpMode`, `validate_ap_interface` | 325 | Validates CLI flag combinations and selects `OP_MODE1`–`OP_MODE8` based on PHY count and AP/Monitor support. Spawns VIFs as a side effect inside `set_opmode()`. |
| `interfaces.py` | `NetworkAdapter`, `NetworkManager`, `is_add_vif_required`, `is_managed_by_network_manager` | 966 | Wraps `PyRIC` (`pyric.pyw`) to enumerate wireless interfaces, detect `AP`/`monitor` modes, set channels/MACs, unblock rfkill, add/delete virtual interfaces (`wfphshr-wlanN`), and invoke `nmcli dev set <iface> manage no`. Uses `00:00:00` as default OUI for MAC randomization. |
| `recon.py` | `AccessPoint`, `AccessPointFinder`, `get_rssi`, `calculate_signal_strength`, `find_encryption_type` | 305 | Passive 2.4 GHz Scapy sniffer. Parses `Dot11Beacon` and `Dot11ProbeResp` (to reveal hidden SSIDs) and tracks associated client MACs. Detects `OPEN`, `WEP`, `WPA`, `WPA2`, and `/WPS` via IE ID `48` (RSN) and `221` (Microsoft OUI `\x00P\xf2\x01` / `\x00P\xf2\x04`). Does not parse WPA3/SAE or RSN AKM suites. |
| `accesspoint.py` | `AccessPoint` (Singleton) | 201 | Launches `roguehostapd` (with KARMA and WPS PBC enabled) or falls back to system `hostapd`. Writes `/tmp/dnsmasq.conf`, launches `dnsmasq`, runs `ifconfig` and `route add`, and parses `/var/lib/misc/dnsmasq.leases` to populate `Victims`. |
| `firewall.py` | `Fw` | 57 | Executes `iptables` commands for NAT masquerading (`nat()`) or DNAT redirection of TCP 80/443 and TCP/UDP 53 to `10.0.0.1` (`redirect_requests_localhost()`). On exit, runs `iptables -F` and `iptables -t nat -F` globally. |
| `extensions.py` | `ExtensionManager`, `register_backend_funcs` | 395 | Dynamically loads extensions from `wifiphisher.extensions.<name>` expecting class `<Name>` (`.title()`). Runs 3 threads: Scapy `dot11.sniff` listener, raw `L2Socket` transmitter, and channel hopper. Exposes `get_ui_funcs()` and `get_backend_funcs()` to `phishinghttp.py`. |
| `phishinghttp.py` | `DowngradeToHTTP`, `BackendHandler`, `CaptivePortalHandler`, `runHTTPServer` | 216 | Tornado web server serving rendered HTML templates on `8080` and redirecting HTTPS (`443`, self-signed cert) to HTTP. Logs all GET/POST requests to `/tmp/wifiphisher-http-requests.txt`, regex-matches credentials in POST bodies, triggers OS fingerprinting, and dispatches JSON POSTs on `/backend/` to extension callbacks. |
| `phishingpage.py` | `PhishingTemplate`, `TemplateManager`, `config_section_map` | 428 | Discovers template directories containing `config.ini` and `html/*.html`, parses `[info]` and `[context]` INI sections, merges beacon metadata into Tornado template context, and manages temporary copied files (vendor logos, payloads). |
| `macmatcher.py` | `MACMatcher` | 133 | Loads ~23,800 pipe-delimited OUI records (`PREFIX|Vendor|Logo`) from `wifiphisher-mac-prefixes` into an in-memory dict for vendor name and logo lookup. |
| `victim.py` | `Victim`, `Victims` (Singleton) | 129 | Stores connected DHCP clients keyed by MAC, looks up vendor via `MACMatcher` (re-reading the 23,800-line file per victim!), and infers OS (`Android`, `iOS/MacOS`, `Windows`) by matching HTTP request URLs against `wifiphisher-os-initial-requests`. |
| `sniffer.py` | `Sniffer`, `sniffTraffic` | 948 | Ported from Dan McInerney's `net-creds`. Sniffs clear-text credentials across HTTP, FTP, POP/IMAP/SMTP, Telnet, IRC, SNMP, NTLMv1/v2, and Kerberos v5 on the MITM Internet interface and logs to `/tmp/wifiphisher-credentials.txt`. |
| `tui.py` | `TuiTemplateSelection`, `TuiApSel`, `TuiMain` | 1037 | Full-screen `curses` UI handling pagination, terminal resizing, AP table rendering, template selection, and live attack dashboard. |
| `uimethods.py` | `uimethod` decorator | 13 | Marks extension methods with `is_uimethod = True` so Tornado templates can invoke them during rendering. |
| `utilities.py` | `execute_commands` | 27 | Helper running shell commands via `Popen(command.split())` and logging stderr. |

---

## 3. Modular Extension Architecture (`wifiphisher/extensions/`)

### Extension Contract

Every extension must reside in `wifiphisher/extensions/<module>.py` with a class named `<Module>` (`extension.title()`) implementing:

1. `__init__(self, shared_data)` — Receives a `namedtuple` containing target AP metadata, `APs` list, `roguehostapd` reference, `rogue_ap_mac`, `is_freq_hop_allowed`, and `args`.
2. `send_channels(self) -> list[str]` — Declares 2.4 GHz channels of interest for channel hopping.
3. `get_packet(self, pkt) -> defaultdict(list)` — Receives each sniffed Scapy `Dot11` frame and returns `{channel_or_asterisk: [crafted_frames]}` for injection.
4. `send_output(self) -> list[str]` — Returns live status lines for the TUI.
5. `on_exit(self)` — Cleanup hook.
6. Optional decorators: `@uimethods.uimethod` (template rendering hooks) and `@extensions.register_backend_funcs` (AJAX `/backend/` endpoints).

### Bundled Extensions Inventory

| Extension | Class | Purpose | Offensive / Defensive Classification |
|---|---|---|---|
| `deauth.py` | `Deauth` | Crafts 802.11 Disassociation (`subtype=10`) and Deauthentication (`subtype=12`) frames for broadcast and bidirectional client-AP pairs; tracks target AP channel switches. | **Offensive (DoS)** — Excluded from M WiFi Security Lab. |
| `knownbeacons.py` | `Knownbeacons` | Broadcasts rotating buckets of 60 beacon frames from `wifiphisher-known-open-wlans` (211 common public SSIDs) every 20 seconds to trigger client auto-connect. | **Offensive (Auto-Association)** — Excluded. |
| `lure10.py` | `Lure10` | Replays previously captured BSSIDs as empty-SSID beacons to spoof Windows Location Service / Wi-Fi Sense. | **Offensive (Location Spoofing)** — Excluded. |
| `wpspbc.py` | `Wpspbc` | Sniffs beacons for WPS Push-Button IE (`0x1012`), pauses deauth, and uses `wpa_supplicant`/`wpa_cli wps_pbc` to auto-associate. Exposes `get_wps_state_handler` backend endpoint. | **Offensive (WPS Exploitation)** — Excluded; M WiFi Security Lab only passively observes WPS presence. |
| `handshakeverify.py` | `Handshakeverify` | Exposes `psk_verify` AJAX endpoint that writes submitted passwords to `/tmp/keyfile.tmp` and runs `/bin/cowpatty` against a captured `.pcap` handshake. | **Offensive (Credential Validation)** — Excluded. |
| `roguehostapdinfo.py` | `Roguehostapdinfo` | Polls `roguehostapd.get_karma_data()` to classify probing clients as Evil Twin, KARMA, or Known Beacons victims. | **Offensive Telemetry** — Replaced in M WiFi Security Lab by *defensive* Rogue AP Detection. |

---

## 4. Bundled Phishing Templates (`wifiphisher/data/phishing-pages/`)

| Template | `config.ini` Name | Mechanism |
|---|---|---|
| `firmware-upgrade` | Firmware Upgrade Page | Imitates a generic router admin firmware upgrade page requesting WPA/WPA2 PSK; supports AJAX verification via `handshakeverify` or WPS PBC. |
| `oauth-login` | OAuth Login Page | Imitates a free Wi-Fi hotspot with a draggable JS popup (`JSFrame.js`) mimicking a Facebook OAuth login window (including auto-submission on Cancel). |
| `plugin_update` | Browser Plugin Update | Prompts connected users to download an executable (`PayloadPath`, e.g., `update.exe`). |
| `wifi_connect` | Network Manager Connect | Displays a fake browser "Connection Failed" page overlaid with an OS-specific (Windows/macOS/iOS/Android) Wi-Fi network manager dialog requesting the PSK. |

*In M WiFi Security Lab, none of these credential-harvesting or malware-delivery templates are reused. Instead, Module 5 implements a completely independent, isolated **Captive Portal Awareness Lab** with explicit educational banners, URL verification exercises, and synthetic-only test data.*

---

## 5. Existing Test Suite Analysis (`tests/`)

| Test File | Framework | Scope | Status / Issues |
|---|---|---|---|
| `test_deauth.py` | `unittest` + `mock` | Tests `Deauth._craft_packet`, `_extract_bssid`, `_add_clients`, `get_packet`, `send_channels`, `send_output`. | Relies on external `mock` package instead of `unittest.mock`; several assertions index `defaultdict` with integers `result[0]` / `result[1]` (legacy tuple API mismatch). |
| `test_extensions.py` | `unittest` + `mock` | Dynamically creates temporary extension modules in `tests/extensions/` and verifies `ExtensionManager` packet/output aggregation. | Mutates filesystem and `os.chdir()` at import time. |
| `test_interfaces.py` | `unittest` + `pytest` + `mock` | Tests `NetworkAdapter`, `NetworkManager`, and legacy `dbus` NetworkManager checks (1,379 LOC). | **Entire file skipped** via `pytestmark = pytest.mark.skip('Skipping for now.')` because `interfaces.py` migrated from `dbus` to `nmcli` without updating tests. |
| `test_lure10.py` | `unittest` + `mock` | Tests `Lure10` beacon crafting and output messaging. | Clean unit test using `io.StringIO` mock. |
| `test_victims.py` | `unittest` | Tests `Victims` singleton, OUI vendor lookup, IP update, and OS URL matching. | Relies on global singleton state without `tearDown` reset; depends on relative `os.chdir()`. |

**Untested Areas in Original Repo:** `recon.py`, `opmode.py`, `accesspoint.py`, `firewall.py`, `phishinghttp.py`, `phishingpage.py`, `sniffer.py`, `tui.py`, `macmatcher.py`, `wpspbc.py`, `knownbeacons.py`, `handshakeverify.py`, `roguehostapdinfo.py`, and `pywifiphisher.py` have **zero unit tests**.
