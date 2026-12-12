# Build & Deployment Guide — M WiFi Security Lab

**Powered by M Designs**

---

## 1. Source Distribution Deployment (Kali / Ubuntu / Debian)

```bash
git clone <repository-url> m-wifi-security-lab
cd m-wifi-security-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
python3 main.py
```

## 2. Standalone Desktop Packaging (PyInstaller)

To package **M WiFi Security Lab** as a standalone Linux desktop binary:

```bash
pip install pyinstaller
pyinstaller --noconfirm --windowed --name "MWiFiSecurityLab" \
    --hidden-import sqlalchemy.sql.default_comparator \
    main.py
```

Output binary will be generated in `dist/MWiFiSecurityLab/`.

## 3. Linux Desktop Entry (`.desktop`)

Create `/usr/local/share/applications/m-wifi-security-lab.desktop`:

```ini
[Desktop Entry]
Name=M WiFi Security Lab
Comment=Wireless Security Auditing & Monitoring Platform (Powered by M Designs)
Exec=/opt/m-wifi-security-lab/.venv/bin/python /opt/m-wifi-security-lab/main.py
Terminal=false
Type=Application
Categories=Network;Security;
```

## 4. Database Migrations & Backups

- SQLite database defaults to `data/mwifi_security_lab.db` (WAL mode, foreign keys enforced).
- Schema migrations run automatically on startup via `database/migrations.py` (`schema_migrations` table).
- Back up the database safely using SQLite's online backup command:
  ```bash
  sqlite3 data/mwifi_security_lab.db ".backup 'backup_mwifi.db'"
  ```
