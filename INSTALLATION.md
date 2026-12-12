# Installation Guide — M WiFi Security Lab

**Powered by M Designs**

---

## 1. Supported Operating Systems

- **Primary Production Targets:** Kali Linux, Ubuntu (22.04+ / 24.04+), Debian (12+)
- **Development / Hardware-Free Mock Mode:** Linux, Windows, macOS (Python 3.10+)

## 2. System Prerequisites (Linux)

Install Python 3, Qt6 runtime libraries, and standard Linux wireless utilities:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip network-manager iw \
    libegl1 libxcb-cursor0 libxkbcommon0 libgl1
```

> **Note:** M WiFi Security Lab does **not** require `hostapd`, `roguehostapd`, `dnsmasq`, `cowpatty`, or C header compilation (`libnl-3-dev` / `libssl-dev`).

## 3. Python Virtual Environment Setup

```bash
python3 -m venv .venv
source .venv/bin/activate      # On Windows PowerShell: .venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

## 4. Launching the Application

### Standard Launch (Auto-detects `nmcli` / `iw`, falls back to Mock)
```bash
python3 main.py
```

### Hardware-Free Lab / Demo Mode
```bash
python3 main.py --provider mock
```

### Custom SQLite Database Path
```bash
python3 main.py --db /path/to/audit_lab.db
```

## 5. Verifying Installation

Run the automated test suite (requires no physical Wi-Fi hardware):

```bash
pytest
```
