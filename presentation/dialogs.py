"""Modal dialogs for mandatory audit authorization and approved AP management."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
)


class AuthorizationDialog(QDialog):
    """Mandatory pre-audit authorization confirmation gate."""

    def __init__(
        self,
        default_auditor: str = "M Designs Security Auditor",
        default_org: str = "M Designs",
        interfaces: list[str] | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Authorization Confirmation — M WiFi Security Lab")
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        banner = QLabel(
            "MANDATORY AUTHORIZATION GATE\n"
            "M WiFi Security Lab operates strictly in passive, non-disruptive defensive mode. "
            "Confirm explicit authorization before starting any wireless audit session."
        )
        banner.setWordWrap(True)
        banner.setStyleSheet(
            "background-color: #FBBF24; color: #0F172A; padding: 12px; "
            "border-radius: 8px; font-weight: 700;"
        )
        layout.addWidget(banner)

        form = QFormLayout()
        self.title_input = QLineEdit("Authorized Wireless Security Audit")
        self.auditor_input = QLineEdit(default_auditor)
        self.org_input = QLineEdit(default_org)
        self.ref_input = QLineEdit("AUTH-2026-LAB-01")
        self.scope_input = QTextEdit("Authorized passive security assessment of M Designs lab environment.")
        self.scope_input.setMaximumHeight(72)

        self.iface_combo = QComboBox()
        for iface in interfaces or ["mock-wlan0"]:
            self.iface_combo.addItem(iface)

        form.addRow("Audit Title:", self.title_input)
        form.addRow("Auditor Name:", self.auditor_input)
        form.addRow("Organization:", self.org_input)
        form.addRow("Authorization Ref / Ticket:", self.ref_input)
        form.addRow("Wireless Interface:", self.iface_combo)
        form.addRow("Authorized Scope:", self.scope_input)
        layout.addLayout(form)

        self.confirm_checkbox = QCheckBox(
            "I confirm I have explicit written authorization to audit this wireless environment "
            "using passive, non-disruptive monitoring only."
        )
        layout.addWidget(self.confirm_checkbox)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Confirm & Start Audit")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        if not self.confirm_checkbox.isChecked():
            QMessageBox.warning(
                self,
                "Authorization Required",
                "You must check the authorization confirmation box before starting an audit.",
            )
            return
        if len(self.ref_input.text().strip()) < 3 or len(self.scope_input.toPlainText().strip()) < 5:
            QMessageBox.warning(
                self,
                "Incomplete Authorization Details",
                "Please provide a valid authorization reference and scope description.",
            )
            return
        self.accept()

    def get_values(self) -> dict:
        return {
            "title": self.title_input.text().strip(),
            "auditor_name": self.auditor_input.text().strip(),
            "organization": self.org_input.text().strip(),
            "authorization_reference": self.ref_input.text().strip(),
            "scope_description": self.scope_input.toPlainText().strip(),
            "interface_name": self.iface_combo.currentText(),
            "confirmed_passive_only": self.confirm_checkbox.isChecked(),
        }


class AddApprovedAPDialog(QDialog):
    """Dialog to add or update an authorized AP in the Approved AP Inventory."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add Approved Access Point")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.ssid_input = QLineEdit()
        self.ssid_input.setPlaceholderText("e.g., MDesigns-Corp")
        self.bssid_input = QLineEdit()
        self.bssid_input.setPlaceholderText("e.g., 00:1A:2B:10:20:01")

        self.sec_combo = QComboBox()
        self.sec_combo.addItems(["WPA3", "WPA2/WPA3", "WPA2-Enterprise", "WPA2"])

        self.chan_spin = QSpinBox()
        self.chan_spin.setRange(1, 177)
        self.chan_spin.setValue(36)

        self.vendor_input = QLineEdit("Cisco Systems")
        self.location_input = QLineEdit()
        self.location_input.setPlaceholderText("e.g., HQ Floor 1")
        self.notes_input = QLineEdit()

        form.addRow("SSID:", self.ssid_input)
        form.addRow("BSSID (MAC):", self.bssid_input)
        form.addRow("Expected Security:", self.sec_combo)
        form.addRow("Expected Channel:", self.chan_spin)
        form.addRow("Expected Vendor:", self.vendor_input)
        form.addRow("Location:", self.location_input)
        form.addRow("Notes:", self.notes_input)
        layout.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self) -> None:
        if not self.ssid_input.text().strip() or len(self.bssid_input.text().strip()) < 17:
            QMessageBox.warning(
                self,
                "Invalid Entry",
                "Please enter a valid SSID and 48-bit BSSID (XX:XX:XX:XX:XX:XX).",
            )
            return
        self.accept()

    def get_values(self) -> dict:
        return {
            "ssid": self.ssid_input.text().strip(),
            "bssid": self.bssid_input.text().strip(),
            "expected_security": self.sec_combo.currentText(),
            "expected_channel": self.chan_spin.value(),
            "expected_vendor": self.vendor_input.text().strip() or "Unknown",
            "location_label": self.location_input.text().strip(),
            "notes": self.notes_input.text().strip(),
        }
