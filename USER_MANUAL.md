# User Manual — M WiFi Security Lab

**Wireless Security Auditing & Monitoring Platform**  
*Powered by M Designs*

---

## 1. Starting an Authorized Audit Session

1. Launch **M WiFi Security Lab** (`python3 main.py`).
2. Click **Start Authorized Audit** in the top bar.
3. In the **Authorization Confirmation** dialog, enter:
   - Audit Title, Auditor Name, and Organization
   - Authorization Reference / Ticket ID
   - Authorized Scope Description
   - Target Wireless Interface (or `mock-wlan0` in lab mode)
4. Check the mandatory confirmation box acknowledging authorized, passive-only, non-disruptive monitoring, then click **Confirm & Start Audit**.

## 2. Navigating the Modules

- **Dashboard:** Monitor live KPI cards (networks, APs, WPA2/WPA3, open networks, suspicious APs, devices, alerts), protocol/channel charts, and recent activity logs. Toggle **Auto-Monitor** in the top bar for periodic passive refresh.
- **Wi-Fi Scanner:** Filter by SSID, BSSID, vendor, or security protocol; click column headers to sort; click **Run Passive Scan** to refresh or **Export CSV** to save the inventory.
- **Rogue AP Detection:**
  - *Security Alert History:* Review duplicate SSID, unexpected BSSID, encryption downgrade, and RSSI anomaly alerts and click **Acknowledge Selected Alert**.
  - *Approved AP Inventory:* Maintain your organization's authorized BSSID/SSID/security baseline via **Add Approved AP** and **Remove Selected**.
- **Security Assessment:** Inspect overall passive risk score (0–100) and click any finding row to view its full passive-observation explanation and recommended mitigation.
- **Awareness Portal Lab:**
  - Select an educational scenario and click **Start Local Demo Portal** (binds strictly to `127.0.0.1`).
  - Open in a local browser to view the educational warning banner and synthetic-only (`DEMO-`) demonstration form.
  - Complete the **URL Verification Training Drill** and review recorded training sessions.
- **Device Monitor:** View passively observed devices, vendors, signal strength, associated network, and retention expiration dates. Click **Purge Expired Records** to enforce retention policies immediately.
- **Traffic Monitor:** Inspect aggregate packet/byte counters, protocol distribution, volume graphs, and suspicious passive indicators, or export a CSV traffic summary.
- **Audit Reports:** Enter a report title and click **Generate PDF Report**, **Generate Excel (.xlsx)**, or **Generate CSV**. Previously generated reports are tracked in the history table.
- **Settings & About:** Switch between Dark and Light themes, select the wireless provider (`auto`, `mock`, `nmcli`, `iw`), configure scan intervals, MAC pseudonymization, retention days, and auditor defaults.
