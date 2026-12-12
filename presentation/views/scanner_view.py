"""Module 2: Authorized Passive Wi-Fi Network Scanner View with live AP RSSI Timeline."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional

import pyqtgraph as pg
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from models.entities import AccessPoint, NetworkObservation
from presentation.widgets import SectionHeader, configure_modern_table


class ScannerView(QWidget):
    """Passive Wi-Fi network discovery table with search, filtering, sorting, CSV export, and RSSI timeline."""

    def __init__(
        self,
        on_scan_now: Callable[[], None],
        on_export_csv: Callable[[Path], None],
        on_fetch_ap_history: Optional[Callable[[int], List[NetworkObservation]]] = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._on_scan_now = on_scan_now
        self._on_export_csv = on_export_csv
        self._on_fetch_ap_history = on_fetch_ap_history
        self._all_aps: List[AccessPoint] = []
        self._selected_bssid: Optional[str] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Wi-Fi Network Scanner",
            "Authorized passive wireless discovery — read-only, never auto-connects to discovered networks",
        )
        self.scan_btn = QPushButton("Run Passive Scan")
        self.scan_btn.clicked.connect(self._on_scan_now)
        self.export_btn = QPushButton("Export CSV")
        self.export_btn.setProperty("secondary", True)
        self.export_btn.clicked.connect(self._handle_export)
        header.action_layout.addWidget(self.scan_btn)
        header.action_layout.addWidget(self.export_btn)
        root.addWidget(header)

        # Filter toolbar
        filter_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search by SSID, BSSID, or Vendor...")
        self.search_input.textChanged.connect(self._apply_filters)

        self.proto_filter = QComboBox()
        self.proto_filter.addItems(
            [
                "All Protocols",
                "WPA3",
                "WPA3-Enterprise",
                "WPA2/WPA3",
                "WPA2",
                "WPA2-Enterprise",
                "OWE",
                "WPA",
                "WEP",
                "OPEN",
            ]
        )
        self.proto_filter.currentTextChanged.connect(self._apply_filters)

        self.count_label = QLabel("0 Access Points")
        self.count_label.setObjectName("PageSubtitle")

        filter_row.addWidget(self.search_input, 3)
        filter_row.addWidget(self.proto_filter, 1)
        filter_row.addWidget(self.count_label)
        root.addLayout(filter_row)

        # AP Table
        self.table = QTableWidget()
        configure_modern_table(
            self.table,
            [
                "SSID",
                "BSSID",
                "Channel",
                "Freq (MHz)",
                "Signal (dBm)",
                "Encryption",
                "Protocol",
                "Vendor",
                "First Detected",
                "Last Detected",
            ],
        )
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        root.addWidget(self.table, 3)

        # Live AP Signal Strength (RSSI) Timeline Panel
        timeline_card = QFrame()
        timeline_card.setObjectName("Card")
        tl_lay = QVBoxLayout(timeline_card)
        tl_lay.setContentsMargins(12, 10, 12, 10)
        tl_lay.setSpacing(6)

        tl_header = QHBoxLayout()
        self.timeline_title = QLabel("AP SIGNAL STRENGTH TIMELINE — Select an Access Point above")
        self.timeline_title.setObjectName("CardTitle")
        self.timeline_stats = QLabel("")
        self.timeline_stats.setObjectName("PageSubtitle")
        tl_header.addWidget(self.timeline_title)
        tl_header.addStretch()
        tl_header.addWidget(self.timeline_stats)
        tl_lay.addLayout(tl_header)

        self.rssi_chart = pg.PlotWidget()
        self.rssi_chart.setBackground("#1E293B")
        self.rssi_chart.setMaximumHeight(165)
        self.rssi_chart.showGrid(x=True, y=True, alpha=0.2)
        self.rssi_chart.setLabel("left", "RSSI", units="dBm")
        self.rssi_chart.setLabel("bottom", "Passive Observation Sample")
        self.rssi_chart.setYRange(-100, -20)
        self.rssi_chart.setMenuEnabled(False)
        tl_lay.addWidget(self.rssi_chart)

        root.addWidget(timeline_card, 1)

    def apply_theme(self, theme: str) -> None:
        bg = "#1E293B" if theme == "dark" else "#FFFFFF"
        self.rssi_chart.setBackground(bg)

    def set_access_points(self, aps: List[AccessPoint]) -> None:
        self._all_aps = list(aps)
        self._apply_filters()
        if self._selected_bssid:
            self._refresh_timeline_for_bssid(self._selected_bssid)

    def _apply_filters(self) -> None:
        query = self.search_input.text().strip().lower()
        proto = self.proto_filter.currentText()

        filtered = []
        for ap in self._all_aps:
            if proto != "All Protocols" and ap.security_protocol.upper() != proto.upper():
                continue
            if query:
                haystack = f"{ap.ssid} {ap.bssid} {ap.vendor}".lower()
                if query not in haystack:
                    continue
            filtered.append(ap)

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(filtered))
        for row_idx, ap in enumerate(filtered):
            values = [
                ap.ssid,
                ap.bssid,
                str(ap.channel),
                str(ap.frequency_mhz),
                f"{ap.signal_dbm} dBm ({ap.signal_quality}%)",
                ap.encryption_type,
                ap.security_protocol + (" / WPS" if ap.wps_observable else ""),
                ap.vendor,
                ap.first_seen_at.strftime("%H:%M:%S") if ap.first_seen_at else "",
                ap.last_seen_at.strftime("%H:%M:%S") if ap.last_seen_at else "",
            ]
            for col_idx, val in enumerate(values):
                item = QTableWidgetItem(val)
                if col_idx in (2, 3):
                    item.setTextAlignment(Qt.AlignCenter)
                if ap.is_rogue_flagged:
                    item.setForeground(QColor("#FBBF24"))
                elif ap.security_protocol.upper() in ("OPEN", "WEP"):
                    item.setForeground(QColor("#EF4444"))
                self.table.setItem(row_idx, col_idx, item)

        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()
        self.count_label.setText(f"{len(filtered)} of {len(self._all_aps)} Access Points")

    def _on_selection_changed(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        bssid_item = self.table.item(row, 1)
        if bssid_item is None:
            return
        self._selected_bssid = bssid_item.text()
        self._refresh_timeline_for_bssid(self._selected_bssid)

    def _refresh_timeline_for_bssid(self, bssid: str) -> None:
        ap = next((a for a in self._all_aps if a.bssid == bssid), None)
        if ap is None or self._on_fetch_ap_history is None:
            return

        history = self._on_fetch_ap_history(ap.id)
        self.rssi_chart.clear()
        self.timeline_title.setText(f"RSSI TIMELINE — {ap.ssid} ({ap.bssid}) | Ch {ap.channel}")

        if not history:
            self.timeline_stats.setText("No passive samples recorded yet")
            return

        signals = [obs.signal_dbm for obs in history]
        x = list(range(1, len(signals) + 1))
        pen_color = "#FBBF24" if ap.is_rogue_flagged else "#059669"
        self.rssi_chart.plot(
            x,
            signals,
            pen=pg.mkPen(pen_color, width=2.5),
            symbol="o",
            symbolSize=6,
            symbolBrush=pen_color,
        )
        avg_sig = sum(signals) / len(signals)
        self.timeline_stats.setText(
            f"Samples: {len(signals)} | Min: {min(signals)} dBm | Avg: {avg_sig:.1f} dBm | Max: {max(signals)} dBm"
        )

    def _handle_export(self) -> None:
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Export Wi-Fi Scan to CSV", "wifi_scan_export.csv", "CSV Files (*.csv)"
        )
        if file_path:
            try:
                self._on_export_csv(Path(file_path))
                QMessageBox.information(self, "Export Complete", f"Saved CSV to:\n{file_path}")
            except Exception as exc:
                QMessageBox.critical(self, "Export Error", str(exc))
