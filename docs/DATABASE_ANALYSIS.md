# Database & Storage Analysis

This document examines how `wifiphisher` stores data and configuration, and defines the normalized SQLite + SQLAlchemy relational database design for **M WiFi Security Lab**.

---

## 1. Original Repository (`wifiphisher`) Storage Analysis

Wifiphisher does **not** use a database engine (no SQLite, no ORM, no schema migrations). All runtime data is ephemeral, unstructured, or stored in flat files:

| Storage Artifact | Location | Format | Lifecycle & Limitations |
|---|---|---|---|
| **IEEE OUI Vendor Table** | `wifiphisher/data/wifiphisher-mac-prefixes` | Pipe-delimited text (`PREFIX\|Vendor\|Logo`, ~23,800 lines) | Loaded into Python dict on startup; re-parsed from disk every time a new `Victim` is created (`victim.py:34`). |
| **OS Fingerprint Rules** | `wifiphisher/data/wifiphisher-os-initial-requests` | Pipe-delimited text (`OS\|URL`, 16 lines) | Held open as a raw file handle (`self.url_file = open(...)`) in `Victims` singleton without context management or close. |
| **Known Open WLANs** | `wifiphisher/data/wifiphisher-known-open-wlans` | Line-delimited text (211 SSIDs) | Static list for Known Beacons attack. |
| **Template Configuration** | `data/phishing-pages/<name>/config.ini` | INI (`[info]`, `[context]`) | Mutated in place on disk when serving payloads (`PhishingTemplate.update_config_file`). |
| **Discovered APs & Clients** | In-memory Python lists/dicts (`recon.py`, `pywifiphisher.py`) | Volatile memory | Completely lost when process exits; no timestamps, no historical baseline, no audit trail. |
| **Connected Victims** | In-memory `Victims` singleton + `/var/lib/misc/dnsmasq.leases` | Plain text / volatile | Deleted on exit (`os.remove('/var/lib/misc/dnsmasq.leases')`). |
| **HTTP & Credential Logs** | `/tmp/wifiphisher-http-requests.txt`, `/tmp/wifiphisher-credentials.txt`, optional `-cP` file | Unstructured plain text | Stored world-readable in `/tmp/`; unlinked on exit; no structured querying or reporting. |
| **Lure10 Captures** | `wifiphisher/data/locs/area_YYYYMMDD_HHMMSS` | Space-delimited `BSSID SSID` | Written inside the package installation directory (`LOCS_DIR`). |
| **Runtime Configs** | `/tmp/dnsmasq.conf`, `/tmp/hostapd.deny`, `/tmp/keyfile.tmp`, `/tmp/wpa_supplicant.conf` | Ephemeral config files | Predictable `/tmp/` paths (symlink/TOCTOU risk); incomplete cleanup on crash. |

### Key Gaps Identified
- No historical network inventory or approved AP baseline for rogue AP detection.
- No structured audit sessions, auditor attribution, or authorization records.
- No relational linkage between observations, devices, findings, alerts, and exported reports.
- No data retention policy or privacy controls for observed client identifiers.

---

## 2. M WiFi Security Lab Normalized SQLite Schema

M WiFi Security Lab uses **SQLite** with **SQLAlchemy 2.0 ORM** and versioned schema migrations (`database/migrations.py` with a `schema_migrations` version table + `PRAGMA foreign_keys = ON` and WAL journal mode).

### 2.1 Entity-Relationship Diagram

```mermaid
erDiagram
    users {
        int id PK
        string username UK
        string full_name
        string email
        string role
        string organization
        bool is_active
        datetime created_at
        datetime updated_at
    }

    audit_sessions {
        int id PK
        int user_id FK
        string title
        string scope_description
        string authorization_reference
        bool authorization_confirmed
        datetime authorized_at
        string interface_name
        string mode
        string status
        datetime started_at
        datetime ended_at
        datetime created_at
        datetime updated_at
    }

    wireless_networks {
        int id PK
        int audit_session_id FK
        string ssid
        bool is_hidden
        string primary_security_protocol
        string primary_encryption
        string band
        datetime first_seen_at
        datetime last_seen_at
        datetime created_at
        datetime updated_at
    }

    access_points {
        int id PK
        int network_id FK
        int audit_session_id FK
        string bssid
        string ssid
        string vendor
        int channel
        int frequency_mhz
        int signal_dbm
        int signal_quality
        string encryption_type
        string security_protocol
        bool wps_observable
        bool is_rogue_flagged
        datetime first_seen_at
        datetime last_seen_at
        datetime created_at
        datetime updated_at
    }

    approved_access_points {
        int id PK
        string ssid
        string bssid UK
        string expected_security
        int expected_channel
        string expected_vendor
        string location_label
        string notes
        bool is_active
        datetime created_at
        datetime updated_at
    }

    wireless_devices {
        int id PK
        int audit_session_id FK
        int associated_ap_id FK
        string device_identifier
        string vendor
        int signal_dbm
        string device_type
        datetime first_seen_at
        datetime last_seen_at
        datetime retention_expires_at
        datetime created_at
        datetime updated_at
    }

    network_observations {
        int id PK
        int audit_session_id FK
        int access_point_id FK
        int device_id FK
        int channel
        int signal_dbm
        int packet_count
        int byte_count
        string protocol_summary_json
        datetime observed_at
        datetime created_at
        datetime updated_at
    }

    security_findings {
        int id PK
        int audit_session_id FK
        int access_point_id FK
        string finding_code
        string title
        string category
        string severity
        float risk_score
        string evidence_type
        text explanation
        text recommendation
        datetime assessed_at
        datetime created_at
        datetime updated_at
    }

    security_alerts {
        int id PK
        int audit_session_id FK
        int access_point_id FK
        string alert_type
        string severity
        string title
        text details
        string status
        datetime detected_at
        datetime acknowledged_at
        datetime created_at
        datetime updated_at
    }

    reports {
        int id PK
        int audit_session_id FK
        int generated_by_user_id FK
        string title
        string report_format
        string file_path
        int findings_count
        float overall_risk_score
        datetime generated_at
        datetime created_at
        datetime updated_at
    }

    application_settings {
        int id PK
        string setting_key UK
        string setting_value
        string value_type
        string category
        string description
        datetime created_at
        datetime updated_at
    }

    activity_logs {
        int id PK
        int user_id FK
        int audit_session_id FK
        string action
        string module
        string level
        text message
        string metadata_json
        datetime created_at
        datetime updated_at
    }

    users ||--o{ audit_sessions : "conducts"
    users ||--o{ reports : "generates"
    users ||--o{ activity_logs : "performs"
    audit_sessions ||--o{ wireless_networks : "discovers"
    audit_sessions ||--o{ access_points : "observes"
    audit_sessions ||--o{ wireless_devices : "tracks"
    audit_sessions ||--o{ network_observations : "records"
    audit_sessions ||--o{ security_findings : "produces"
    audit_sessions ||--o{ security_alerts : "raises"
    audit_sessions ||--o{ reports : "exports"
    audit_sessions ||--o{ activity_logs : "logs"
    wireless_networks ||--o{ access_points : "contains"
    access_points ||--o{ wireless_devices : "associates"
    access_points ||--o{ network_observations : "measured_by"
    access_points ||--o{ security_findings : "evaluated_in"
    access_points ||--o{ security_alerts : "triggers"
    wireless_devices ||--o{ network_observations : "generates"
```

### 2.2 Indexing & Integrity Strategy

- **Primary Keys:** Auto-incrementing integer primary keys (`id`) on all 12 tables.
- **Foreign Keys:** Enforced via SQLite `PRAGMA foreign_keys = ON` with `ON DELETE CASCADE` for session-owned observations/findings and `ON DELETE SET NULL` for optional references (`associated_ap_id`, `user_id`).
- **Key Indexes:**
  - `idx_ap_bssid_session` on `access_points(audit_session_id, bssid)` (unique per session)
  - `idx_ap_ssid` on `access_points(ssid)` (fast duplicate SSID / rogue AP lookups)
  - `idx_approved_ap_bssid` (unique) and `idx_approved_ap_ssid` on `approved_access_points`
  - `idx_obs_session_time` on `network_observations(audit_session_id, observed_at)` (fast time-series charting)
  - `idx_alerts_status_severity` on `security_alerts(status, severity, detected_at)`
  - `idx_findings_session_severity` on `security_findings(audit_session_id, severity)`
  - `idx_devices_retention` on `wireless_devices(retention_expires_at)` (automated privacy retention purging)
  - `idx_logs_created_module` on `activity_logs(created_at, module)`
- **Timestamps:** Every table includes `created_at` and `updated_at` (UTC ISO-8601) managed via a shared SQLAlchemy `TimestampMixin`.
- **Privacy Minimization:** `wireless_devices.device_identifier` supports configurable pseudonymization/hashing and automatic expiry via `retention_expires_at` controlled by `application_settings` (default e.g. 7 or 30 days).
