# Security, Limitations & Licensing Analysis

This document details the technical limitations, security defects, and legal/licensing obligations discovered in `research/wifiphisher/`, followed by the defensive security architecture of **M WiFi Security Lab**.

---

## 1. Security Vulnerabilities & Defects in Original `wifiphisher`

Code inspection of `research/wifiphisher/` revealed multiple critical security, stability, and maintainability issues:

| Severity | Location | Finding |
|---|---|---|
| **Critical** | `pywifiphisher.py:620` | **Arbitrary Code Execution via `eval(input(...))`:** When prompting for a payload path, Wifiphisher executes `payload_path = eval(input(...))` while running as `root`. |
| **High** | `handshakeverify.py:64` | **Command Injection Risk:** Constructs a shell-split command string using unescaped string interpolation (`'/bin/cowpatty -f "{}" -r "{}" -s "{}"'.format(..., self.essid)`), where `self.essid` comes from untrusted 802.11 beacon frames over the air. |
| **High** | `accesspoint.py:94,162,166` | **Unrestricted `shell=True` & Global Process Killing:** Uses `subprocess.call(..., shell=True)` and runs `pkill dnsmasq` / `pkill hostapd`, killing unrelated system services. |
| **High** | `firewall.py:28-31` | **Destructive Global Firewall Flush:** `Fw.clear_rules()` runs `iptables -F`, `iptables -X`, `iptables -t nat -F`, `iptables -t nat -X`, wiping all pre-existing host firewall rules on exit without saving/restoring them. |
| **High** | `pywifiphisher.py:288-328` | **Destructive `SIGKILL` of Host Networking:** Stops `NetworkManager` and `avahi-daemon` and sends `SIGKILL` to `wpa_supplicant`, `dhclient`, `dhcpcd`, etc., severing host connectivity. |
| **Medium** | `phishinghttp.py:91-102` | **Path Traversal Risk in Captive Portal:** Concatenates `template_directory + self.request.path[1:]` without canonicalizing (`os.path.realpath`) or validating that the resolved path stays inside `template_directory`. |
| **Medium** | `phishinghttp.py:104`, `sniffer.py:30`, `accesspoint.py:47`, `handshakeverify.py:36` | **Insecure `/tmp/` File Handling:** Writes sensitive logs and configs to predictable paths (`/tmp/wifiphisher-credentials.txt`, `/tmp/keyfile.tmp`, `/tmp/dnsmasq.conf`, `/tmp/wpa_supplicant.conf`) with default permissions. |
| **Medium** | `wifiphisher/data/cert/server.pem` | **Committed Private Key:** Ships a static, publicly known self-signed TLS private key in the repository. |
| **Medium** | `extensions.py:159-163, 384-395` | **Thread Race Conditions & CPU Spin:** `_channel_hop` closes and replaces `self._socket` while `_send` actively transmits on it without locking; `time.sleep(1)` in `_send` is indented outside the `while` loop, causing 100% CPU busy-waiting. |
| **Medium** | `setup.py:19-22, 166` | **Broken Build on Modern Python:** Relies on `distutils` (removed in Python 3.12), deprecated `dependency_links`, and unconditionally calls `shutil.rmtree('tmp')` which crashes if `./tmp` does not exist. |
| **Low** | `sniffer.py`, `wpspbc.py`, `recon.py` | **Python 2/3 Porting Bugs:** Uses `base64.decodestring` (removed in Python 3.9), `.encode('hex')` (removed in Python 3), `str` vs `bytes` comparisons in `wpspbc.py` (`elt_section.info.startswith("\x00P\xf2\x04")`), and `ord()` on `bytes` slicing. |

---

## 2. Technical Limitations of Original `wifiphisher`

1. **2.4 GHz Only:** Hardcodes `ALL_2G_CHANNELS` (1–13/14) in `globals.py` and `recon.py`, completely blind to 5 GHz (UNII-1/2/3) and 6 GHz (Wi-Fi 6E) networks.
2. **No WPA3 / PMF Detection:** `recon.py:find_encryption_type()` only checks RSN IE presence (`ID == 48` → `"WPA2"`) and legacy Microsoft WPA IE (`ID == 221`). It cannot distinguish WPA2-Personal, WPA2-Enterprise, WPA2/WPA3 Transition, WPA3-SAE, or Protected Management Frames (802.11w).
3. **No Analytics, Alerting, or Reporting:** Cannot generate risk scores, detect rogue APs defensively, compare against an approved inventory, or export PDF/Excel/CSV audit reports.
4. **No Hardware-Free Execution Mode:** Crashes immediately without root privileges and Linux `nl80211` wireless hardware, preventing offline analysis, training, or automated CI testing.

---

## 3. GPL-3.0 Licensing & Clean-Room Obligations

`research/wifiphisher/LICENSE.txt` is the **GNU General Public License Version 3 (GPL-3.0)** (note: `setup.py` erroneously lists `LGPLv3` in its PyPI classifiers, but the authoritative `LICENSE.txt` and `README.md` specify **GPL-3.0**).

### Compliance Policy for M WiFi Security Lab
1. **Zero Copied Code:** M WiFi Security Lab will **not** copy, fork, or vendor any Python source code, HTML phishing templates, or data files from `research/wifiphisher/`.
2. **Read-Only Research Reference:** `research/wifiphisher/` remains completely untouched and isolated strictly as an REA reference directory.
3. **Independent Implementation:** Every layer of M WiFi Security Lab (`presentation/`, `application/`, `services/`, `wireless/`, `security/`, `database/`, `models/`, `repositories/`, `reporting/`, `utils/`, `tests/`) will be written cleanly from scratch by M Designs.
4. **No GPL-3.0 Derivative Contamination:** Because no GPL-3.0 code is copied or linked, M WiFi Security Lab is an independent software work with clear provenance documented in [FEATURE_COMPARISON.md](FEATURE_COMPARISON.md).

---

## 4. M WiFi Security Lab Defensive Security Architecture

M WiFi Security Lab enforces a **defensive-by-design** architecture with hard technical guardrails:

### Mandatory Restrictions (Enforced in Code & Architecture)
- **No Deauthentication / Disassociation / DoS:** No raw 802.11 packet injection sockets, no frame transmission helpers.
- **No Rogue AP / KARMA / Evil Twin / Lure10 / Known Beacons:** No `hostapd`, `roguehostapd`, or `dnsmasq` hijacking.
- **No Credential Harvesting or Impersonation:** The Captive Portal Awareness Lab runs strictly on `127.0.0.1`, displays explicit educational warning banners, uses **synthetic demonstration data only**, and never stores, logs, or transmits real credentials.
- **No MITM Interception or Secret Collection:** Network traffic monitoring records only aggregate statistics (packet/byte counts, protocol distribution, device activity summaries) — never payloads, passwords, cookies, session tokens, or private communications.
- **No Automatic Connection to Unknown Networks:** Scanner is strictly passive and read-only.
- **No System Networking Disruption:** Never kills `NetworkManager`, never modifies `iptables` or `sysctl`, never requires root for standard `nmcli` passive scans or mock mode.

### Built-In Safety Controls
1. **Explicit Authorization Confirmation Gate:** Before starting any live or simulated audit session, the user must confirm authorized scope, enter an authorization reference/auditor name, and acknowledge non-disruptive testing terms. Every confirmation is recorded in `audit_sessions` and `activity_logs`.
2. **Honest Passive Evidence Classification:** Security assessments explicitly tag findings as `"Passive Observation"` and never claim an unverified vulnerability is exploited or proven.
3. **Privacy-First Device Retention:** Observed device identifiers support configurable retention policies (`retention_days`) and optional MAC pseudonymization, with automatic expiration cleanup.
4. **Safe Subprocess Execution:** All Linux utility invocations (`nmcli`, `iw`) use argument lists (`shell=False`), strict timeouts, input validation, and structured error handling.
