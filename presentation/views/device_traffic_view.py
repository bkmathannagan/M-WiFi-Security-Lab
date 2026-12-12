"""Modules 6 & 7: Wireless Device Monitor and Defensive Network Traffic Monitoring Views."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Dict, List

import pyqtgraph as pg
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from presentation.widgets import KpiCard, SectionHeader, configure_modern_table
from services.device_traffic_service import TrafficAnalyticsSummary


class DeviceMonitorView(QWidget):
    """Module 6: Passive Wireless Device Monitor with privacy retention controls."""

    def __init__(self, on_purge_expired: Callable[[], int], parent=None) -> None:
        super().__init__(parent)
        self._on_purge = on_purge_expired

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Wireless Device Monitor",
            "Passive observed station inventory with configurable pseudonymization and retention policy",
        )
        purge_btn = QPushButton("Purge Expired Records")
        purge_btn.setProperty("secondary", True)
        purge_btn.clicked.connect(self._handle_purge)
        header.action_layout.addWidget(purge_btn)
        root.addWidget(header)

        self.table = QTableWidget()
        configure_modern_table(
            self.table,
            [
                "Device Identifier",
                "Manufacturer / Vendor",
                "Device Type",
                "Signal (dBm)",
                "Associated Network",
                "First Seen",
                "Last Seen",
                "Retention Expires",
            ],
        )
        root.addWidget(self.table, 1)

    def update_devices(self, rows: List[Dict[str, str]]) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(rows))
        keys = [
            "device_identifier",
            "vendor",
            "device_type",
            "signal_dbm",
            "associated_network",
            "first_seen",
            "last_seen",
            "retention_expires",
        ]
        for idx, row in enumerate(rows):
            for c, key in enumerate(keys):
                self.table.setItem(idx, c, QTableWidgetItem(row.get(key, "")))
        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()

    def _handle_purge(self) -> None:
        count = self._on_purge()
        QMessageBox.information(
            self, "Retention Policy Enforced", f"Removed {count} expired wireless device record(s)."
        )


class TrafficMonitorView(QWidget):
    """Module 7: Defensive Passive Network Traffic Monitoring (aggregate stats only)."""

    def __init__(self, on_export_csv: Callable[[Path], None], parent=None) -> None:
        super().__init__(parent)
        self._on_export_csv = on_export_csv

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Network Traffic Monitoring",
            "Aggregate passive traffic statistics — zero payload, password, or session token collection",
        )
        export_btn = QPushButton("Export Traffic CSV")
        export_btn.setProperty("secondary", True)
        export_btn.clicked.connect(self._handle_export)
        header.action_layout.addWidget(export_btn)
        root.addWidget(header)

        kpi_row = QHBoxLayout()
        self.card_pkts = KpiCard("Total Packets", "0", "#059669")
        self.card_bytes = KpiCard("Total Volume (KB)", "0", "#3B82F6")
        self.card_ind = KpiCard("Anomaly Indicators", "0", "#FBBF24")
        for c in (self.card_pkts, self.card_bytes, self.card_ind):
            kpi_row.addWidget(c)
        root.addLayout(kpi_row)

        charts_row = QHBoxLayout()
        self.vol_chart = pg.PlotWidget(title="Passive Traffic Volume (Packets / Window)")
        self.vol_chart.setBackground("#1E293B")
        self.vol_chart.showGrid(x=True, y=True, alpha=0.2)

        self.proto_chart = pg.PlotWidget(title="Protocol Distribution (Packets)")
        self.proto_chart.setBackground("#1E293B")
        self.proto_chart.showGrid(x=False, y=True, alpha=0.2)

        charts_row.addWidget(self._wrap(self.vol_chart), 1)
        charts_row.addWidget(self._wrap(self.proto_chart), 1)
        root.addLayout(charts_row, 2)

        ind_card = QFrame()
        ind_card.setObjectName("Card")
        ind_lay = QVBoxLayout(ind_card)
        ind_title = QLabel("SUSPICIOUS PASSIVE TRAFFIC INDICATORS")
        ind_title.setObjectName("CardTitle")
        self.indicators_list = QListWidget()
        self.indicators_list.setMaximumHeight(120)
        ind_lay.addWidget(ind_title)
        ind_lay.addWidget(self.indicators_list)
        root.addWidget(ind_card, 1)

    @staticmethod
    def _wrap(widget: QWidget) -> QFrame:
        f = QFrame()
        f.setObjectName("Card")
        lay = QVBoxLayout(f)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.addWidget(widget)
        return f

    def apply_theme(self, theme: str) -> None:
        bg = "#1E293B" if theme == "dark" else "#FFFFFF"
        self.vol_chart.setBackground(bg)
        self.proto_chart.setBackground(bg)

    def update_analytics(self, summary: TrafficAnalyticsSummary) -> None:
        self.card_pkts.set_value(f"{summary.total_packets:,}")
        self.card_bytes.set_value(f"{summary.total_bytes / 1024.0:,.1f}")
        self.card_ind.set_value(str(len(summary.suspicious_indicators)))

        self.vol_chart.clear()
        if summary.volume_series_packets:
            x = list(range(1, len(summary.volume_series_packets) + 1))
            self.vol_chart.plot(
                x,
                summary.volume_series_packets,
                pen=pg.mkPen("#059669", width=2.5),
                symbol="o",
                symbolBrush="#10B981",
            )

        self.proto_chart.clear()
        if summary.protocol_totals:
            labels = list(summary.protocol_totals.keys())
            vals = [summary.protocol_totals[k] for k in labels]
            x = list(range(len(labels)))
            self.proto_chart.addItem(pg.BarGraphItem(x=x, height=vals, width=0.55, brush="#3B82F6"))
            self.proto_chart.getAxis("bottom").setTicks([list(zip(x, labels))])

        self.indicators_list.clear()
        for item in summary.suspicious_indicators or ["No suspicious passive traffic indicators detected."]:
            self.indicators_list.addItem(item)

    def _handle_export(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Traffic Report", "traffic_monitoring_report.csv", "CSV Files (*.csv)"
        )
        if path:
            try:
                self._on_export_csv(Path(path))
                QMessageBox.information(self, "Export Complete", f"Traffic report saved to:\n{path}")
            except Exception as exc:
                QMessageBox.critical(self, "Export Error", str(exc))
