"""Settings Page and About Page views for M WiFi Security Lab."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from presentation.widgets import SectionHeader


class SettingsView(QWidget):
    """Application settings management page."""

    def __init__(
        self,
        on_save_settings: Callable[[Dict[str, Any]], None],
        on_import_oui: Optional[Callable[[Path], int]] = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._on_save = on_save_settings
        self._on_import_oui = on_import_oui

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        root.addWidget(
            SectionHeader(
                "Application Settings",
                "Configure theme, passive wireless provider, privacy retention policies, and auditor defaults",
            )
        )

        card = QFrame()
        card.setObjectName("Card")
        form = QFormLayout(card)
        form.setContentsMargins(20, 18, 20, 18)
        form.setSpacing(12)

        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["dark", "light"])

        self.provider_combo = QComboBox()
        self.provider_combo.addItems(["auto", "mock", "nmcli", "iw"])

        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(3, 300)
        self.interval_spin.setValue(10)

        self.retention_spin = QSpinBox()
        self.retention_spin.setRange(1, 365)
        self.retention_spin.setValue(14)

        self.pseudo_check = QCheckBox("Pseudonymize observed client MAC addresses (privacy minimization)")
        self.pseudo_check.setChecked(True)

        self.rssi_spin = QSpinBox()
        self.rssi_spin.setRange(10, 60)
        self.rssi_spin.setValue(25)

        self.auditor_input = QLineEdit()
        self.org_input = QLineEdit()

        self.webhook_enabled_check = QCheckBox("Send outbound JSON webhook on Critical Rogue AP alerts")
        self.webhook_url_input = QLineEdit()
        self.webhook_url_input.setPlaceholderText("https://hooks.example.com/services/... (optional)")

        oui_row = QHBoxLayout()
        self.oui_status_lbl = QLabel("Built-in OUI table loaded")
        self.oui_status_lbl.setObjectName("PageSubtitle")
        self.import_oui_btn = QPushButton("Import IEEE OUI (.csv / .txt)")
        self.import_oui_btn.setProperty("secondary", True)
        self.import_oui_btn.clicked.connect(self._handle_import_oui)
        oui_row.addWidget(self.oui_status_lbl, 1)
        oui_row.addWidget(self.import_oui_btn)

        form.addRow("UI Theme:", self.theme_combo)
        form.addRow("Wireless Discovery Provider:", self.provider_combo)
        form.addRow("IEEE OUI Vendor Table:", oui_row)
        form.addRow("Auto-Refresh Interval (sec):", self.interval_spin)
        form.addRow("Device Retention Policy (days):", self.retention_spin)
        form.addRow("Privacy Protection:", self.pseudo_check)
        form.addRow("Rogue RSSI Delta Threshold (dBm):", self.rssi_spin)
        form.addRow("Default Auditor Name:", self.auditor_input)
        form.addRow("Default Organization:", self.org_input)
        form.addRow("SOC Webhook Alerting:", self.webhook_enabled_check)
        form.addRow("SOC Webhook URL:", self.webhook_url_input)

        save_btn = QPushButton("Save Settings")
        save_btn.clicked.connect(self._handle_save)
        form.addRow("", save_btn)

        root.addWidget(card)
        root.addStretch()

    def load_settings(self, settings: Dict[str, Any]) -> None:
        self.theme_combo.setCurrentText(str(settings.get("theme", "dark")))
        self.provider_combo.setCurrentText(str(settings.get("scan_provider", "auto")))
        self.interval_spin.setValue(int(settings.get("scan_interval_seconds", 10)))
        self.retention_spin.setValue(int(settings.get("device_retention_days", 14)))
        self.pseudo_check.setChecked(bool(settings.get("pseudonymize_devices", True)))
        self.rssi_spin.setValue(int(settings.get("rssi_anomaly_threshold_dbm", 25)))
        self.auditor_input.setText(str(settings.get("default_auditor_name", "M Designs Security Auditor")))
        self.org_input.setText(str(settings.get("default_organization", "M Designs")))
        self.webhook_enabled_check.setChecked(bool(settings.get("soc_webhook_enabled", False)))
        self.webhook_url_input.setText(str(settings.get("soc_webhook_url", "")))

    def set_oui_count(self, count: int) -> None:
        self.oui_status_lbl.setText(f"{count:,} OUI vendor prefixes loaded")

    def _handle_import_oui(self) -> None:
        if self._on_import_oui is None:
            return
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Import IEEE OUI Vendor Database",
            "",
            "IEEE OUI Files (*.csv *.txt);;All Files (*)",
        )
        if not file_path:
            return
        try:
            loaded = self._on_import_oui(Path(file_path))
            QMessageBox.information(
                self,
                "IEEE OUI Database Imported",
                f"Successfully imported {loaded:,} vendor OUI entries from:\n{file_path}",
            )
        except Exception as exc:
            QMessageBox.critical(self, "OUI Import Failed", str(exc))

    def _handle_save(self) -> None:
        payload = {
            "theme": self.theme_combo.currentText(),
            "scan_provider": self.provider_combo.currentText(),
            "scan_interval_seconds": self.interval_spin.value(),
            "device_retention_days": self.retention_spin.value(),
            "pseudonymize_devices": self.pseudo_check.isChecked(),
            "rssi_anomaly_threshold_dbm": self.rssi_spin.value(),
            "default_auditor_name": self.auditor_input.text().strip() or "M Designs Security Auditor",
            "default_organization": self.org_input.text().strip() or "M Designs",
            "soc_webhook_enabled": self.webhook_enabled_check.isChecked(),
            "soc_webhook_url": self.webhook_url_input.text().strip(),
        }
        self._on_save(payload)
        QMessageBox.information(self, "Settings Saved", "Application settings updated successfully.")


class AboutView(QWidget):
    """About M WiFi Security Lab & Defensive Architecture Statement."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        root.addWidget(
            SectionHeader(
                "About M WiFi Security Lab",
                "Wireless Security Auditing & Monitoring Platform — Powered by M Designs",
            )
        )

        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(20, 18, 20, 18)

        info = QTextEdit()
        info.setReadOnly(True)
        info.setMarkdown(
            """
### M WiFi Security Lab v1.0.0
**Tagline:** Wireless Security Auditing & Monitoring Platform  
**Brand:** Powered by **M Designs**

---

#### Defensive Security & Ethical Mission
M WiFi Security Lab is an independently developed, modern desktop cybersecurity platform built
for **authorized wireless security auditing, passive monitoring, rogue AP detection, and
security awareness training**.

#### Mandatory Safety Guardrails
- **Strictly Passive Discovery:** Never automatically connects to discovered networks.
- **Non-Disruptive Architecture:** Contains zero deauthentication, disassociation, DoS, or RF jamming functionality.
- **Zero Credential Harvesting:** The Captive Portal Awareness Lab runs strictly on `127.0.0.1` using synthetic demo tokens only.
- **Privacy Minimization:** Observed device identifiers support MAC pseudonymization and automated retention expiry.
- **Explicit Authorization Gate:** All audit sessions require recorded auditor confirmation and scope reference.

#### Technology Stack
Python 3 • PySide6 • SQLite & SQLAlchemy 2.0 • PyQtGraph • ReportLab • OpenPyXL • NetworkManager (`nmcli`) & `iw`
"""
        )
        lay.addWidget(info)
        root.addWidget(card, 1)
