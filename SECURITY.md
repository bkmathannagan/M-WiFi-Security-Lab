# Security Policy & Defensive Architecture — M WiFi Security Lab

**Powered by M Designs**

---

## 1. Defensive Security Principles

M WiFi Security Lab is built exclusively for **authorized defensive wireless auditing, passive monitoring, and cybersecurity awareness**.

### Hard Architectural Restrictions
1. **No Unauthorized Testing:** Every audit session is gated behind `AuthorizationGuard` (`security/authorization.py`), requiring explicit auditor confirmation, scope, and authorization reference persisted in SQLite.
2. **No Deauthentication / Disassociation / DoS:** Zero raw 802.11 packet injection or frame transmission code exists anywhere in the codebase.
3. **No Rogue AP / Evil Twin / KARMA / Lure10 / Known Beacons:** The application never spawns `hostapd`, `roguehostapd`, or `dnsmasq` hijacking services.
4. **No Credential Harvesting or Impersonation:** The Captive Portal Awareness Lab (`services/awareness_lab_service.py`) binds strictly to `127.0.0.1`, displays explicit educational banners, validates synthetic `DEMO-` tokens, and immediately discards form inputs without logging or storing them.
5. **No MITM Interception or Secret Capture:** Traffic monitoring records aggregate packet/byte counts and protocol distributions only — never passwords, session tokens, cookies, or private communications.
6. **No Auto-Connection or Host Network Disruption:** Passive scanning uses read-only `nmcli` / `iw` queries (`shell=False`, strict timeouts) and never kills `NetworkManager` or modifies `iptables`.
7. **Honest Passive Evidence:** All security assessment findings are tagged `"Passive Observation"` and explicitly state that passive observation does not prove active compromise.

## 2. Privacy & Data Minimization

- Client device identifiers support **SHA-256 pseudonymization** (`pseudonymize_devices = true` by default).
- Observed device records carry an automatic `retention_expires_at` timestamp governed by `device_retention_days` (default 14 days) and can be purged on demand.

## 3. Clean-Room & GPL-3.0 Compliance

The `research/wifiphisher/` directory is an unmodified, read-only research clone used solely for Phase 1–2 Reverse Engineering & Analysis (`docs/`). No source code, templates, or data files from `wifiphisher` were copied into M WiFi Security Lab.
