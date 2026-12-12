"""Module 3: Defensive Rogue Access Point Detection & Approved AP Inventory View."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from models.entities import ApprovedAccessPoint, SecurityAlert
from presentation.dialogs import AddApprovedAPDialog
from presentation.widgets import SectionHeader, configure_modern_table


class RogueAPView(QWidget):
    """Displays passive rogue AP alerts and manages the Approved AP Inventory."""

    def __init__(
        self,
        on_add_approved: Callable[[dict], None],
        on_delete_approved: Callable[[int], None],
        on_ack_alert: Callable[[int], None],
        on_export_siem: Optional[Callable[[str, Path], None]] = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._on_add_approved = on_add_approved
        self._on_delete_approved = on_delete_approved
        self._on_ack_alert = on_ack_alert
        self._on_export_siem = on_export_siem
        self._alerts: List[SecurityAlert] = []
        self._approved: List[ApprovedAccessPoint] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Rogue Access Point Detection",
            "Passive anomaly detection against Approved AP Inventory — strictly non-disruptive",
        )
        root.addWidget(header)

        tabs = QTabWidget()

        # Tab 1: Security Alert History
        alert_tab = QWidget()
        alert_lay = QVBoxLayout(alert_tab)
        alert_bar = QHBoxLayout()
        cef_btn = QPushButton("Export SIEM (CEF)")
        cef_btn.setProperty("secondary", True)
        cef_btn.clicked.connect(lambda: self._handle_export_siem("CEF", "CEF Files (*.cef *.log)", "mwifi_alerts.cef"))
        json_btn = QPushButton("Export JSON Alerts")
        json_btn.setProperty("secondary", True)
        json_btn.clicked.connect(lambda: self._handle_export_siem("JSON", "JSON Files (*.json)", "mwifi_alerts.json"))
        ack_btn = QPushButton("Acknowledge Selected Alert")
        ack_btn.clicked.connect(self._handle_ack)
        alert_bar.addStretch()
        alert_bar.addWidget(cef_btn)
        alert_bar.addWidget(json_btn)
        alert_bar.addWidget(ack_btn)
        alert_lay.addLayout(alert_bar)

        self.alert_table = QTableWidget()
        configure_modern_table(
            self.alert_table,
            ["ID", "Severity", "Alert Type", "Status", "Title", "Detected (UTC)", "Details"],
        )
        alert_lay.addWidget(self.alert_table)
        tabs.addTab(alert_tab, "Security Alert History")

        # Tab 2: Approved AP Inventory
        inv_tab = QWidget()
        inv_lay = QVBoxLayout(inv_tab)
        inv_bar = QHBoxLayout()
        add_btn = QPushButton("Add Approved AP")
        add_btn.clicked.connect(self._handle_add)
        del_btn = QPushButton("Remove Selected")
        del_btn.setProperty("secondary", True)
        del_btn.clicked.connect(self._handle_delete)
        inv_bar.addStretch()
        inv_bar.addWidget(add_btn)
        inv_bar.addWidget(del_btn)
        inv_lay.addLayout(inv_bar)

        self.approved_table = QTableWidget()
        configure_modern_table(
            self.approved_table,
            ["ID", "SSID", "BSSID", "Expected Security", "Channel", "Vendor", "Location", "Notes"],
        )
        inv_lay.addWidget(self.approved_table)
        tabs.addTab(inv_tab, "Approved AP Inventory")

        root.addWidget(tabs, 1)

    def update_data(
        self, alerts: List[SecurityAlert], approved_aps: List[ApprovedAccessPoint]
    ) -> None:
        self._alerts = list(alerts)
        self._approved = list(approved_aps)

        self.alert_table.setSortingEnabled(False)
        self.alert_table.setRowCount(len(self._alerts))
        for idx, alert in enumerate(self._alerts):
            row_vals = [
                str(alert.id),
                alert.severity,
                alert.alert_type,
                alert.status.upper(),
                alert.title,
                alert.detected_at.strftime("%Y-%m-%d %H:%M:%S") if alert.detected_at else "",
                alert.details,
            ]
            for c, val in enumerate(row_vals):
                item = QTableWidgetItem(val)
                if alert.severity == "Critical":
                    item.setForeground(QColor("#EF4444"))
                elif alert.severity == "High":
                    item.setForeground(QColor("#FBBF24"))
                self.alert_table.setItem(idx, c, item)
        self.alert_table.setSortingEnabled(True)
        self.alert_table.resizeColumnsToContents()

        self.approved_table.setSortingEnabled(False)
        self.approved_table.setRowCount(len(self._approved))
        for idx, ap in enumerate(self._approved):
            row_vals = [
                str(ap.id),
                ap.ssid,
                ap.bssid,
                ap.expected_security,
                str(ap.expected_channel or ""),
                ap.expected_vendor,
                ap.location_label,
                ap.notes,
            ]
            for c, val in enumerate(row_vals):
                self.approved_table.setItem(idx, c, QTableWidgetItem(val))
        self.approved_table.setSortingEnabled(True)
        self.approved_table.resizeColumnsToContents()

    def _handle_add(self) -> None:
        dlg = AddApprovedAPDialog(self)
        if dlg.exec():
            self._on_add_approved(dlg.get_values())

    def _handle_delete(self) -> None:
        row = self.approved_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Row", "Select an approved AP to remove.")
            return
        ap_id = int(self.approved_table.item(row, 0).text())
        self._on_delete_approved(ap_id)

    def _handle_ack(self) -> None:
        row = self.alert_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Alert", "Select an alert to acknowledge.")
            return
        alert_id = int(self.alert_table.item(row, 0).text())
        self._on_ack_alert(alert_id)

    def _handle_export_siem(self, fmt: str, file_filter: str, default_name: str) -> None:
        if self._on_export_siem is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, f"Export Alerts ({fmt})", default_name, file_filter)
        if not path:
            return
        try:
            self._on_export_siem(fmt, Path(path))
            QMessageBox.information(self, "SIEM Export Complete", f"Exported {fmt} alerts to:\n{path}")
        except Exception as exc:
            QMessageBox.critical(self, "SIEM Export Failed", str(exc))
