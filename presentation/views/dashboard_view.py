"""Module 1: Cybersecurity Dashboard View with KPI cards and real-time PyQtGraph charts."""

from __future__ import annotations

import pyqtgraph as pg
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QVBoxLayout,
    QWidget,
)

from presentation.widgets import KpiCard, SectionHeader
from services.audit_service import DashboardMetrics


class DashboardView(QWidget):
    """Professional cybersecurity dashboard displaying live KPIs and RF analytics."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(14)

        self.header = SectionHeader(
            "Security Operations Dashboard",
            "Real-time passive wireless telemetry, security posture, and recent audit activity",
        )
        root.addWidget(self.header)

        # 8 KPI Cards in a 2x4 grid
        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(12)

        self.card_networks = KpiCard("Wi-Fi Networks", "0", "#059669")
        self.card_aps = KpiCard("Unique Access Points", "0", "#10B981")
        self.card_wpa2 = KpiCard("WPA2 Networks", "0", "#3B82F6")
        self.card_wpa3 = KpiCard("WPA3 Networks", "0", "#059669")
        self.card_open = KpiCard("Open Networks", "0", "#EF4444")
        self.card_suspicious = KpiCard("Suspicious APs", "0", "#FBBF24")
        self.card_devices = KpiCard("Wireless Devices", "0", "#8B5CF6")
        self.card_alerts = KpiCard("Security Alerts", "0", "#EF4444")

        cards = [
            self.card_networks,
            self.card_aps,
            self.card_wpa2,
            self.card_wpa3,
            self.card_open,
            self.card_suspicious,
            self.card_devices,
            self.card_alerts,
        ]
        for idx, card in enumerate(cards):
            kpi_grid.addWidget(card, idx // 4, idx % 4)
        root.addLayout(kpi_grid)

        # Charts row (PyQtGraph)
        charts_row = QHBoxLayout()
        charts_row.setSpacing(12)

        self.proto_chart = self._create_bar_chart("Security Protocol Distribution")
        self.channel_chart = self._create_bar_chart("Channel Congestion (APs per Channel)")

        charts_row.addWidget(self._wrap_chart(self.proto_chart), 1)
        charts_row.addWidget(self._wrap_chart(self.channel_chart), 1)
        root.addLayout(charts_row, 3)

        # Recent Audit Activities
        activity_card = QFrame()
        activity_card.setObjectName("Card")
        act_layout = QVBoxLayout(activity_card)
        act_layout.setContentsMargins(14, 12, 14, 12)
        act_title = QLabel("RECENT AUDIT ACTIVITIES")
        act_title.setObjectName("CardTitle")
        self.activity_list = QListWidget()
        self.activity_list.setMaximumHeight(140)
        act_layout.addWidget(act_title)
        act_layout.addWidget(self.activity_list)
        root.addWidget(activity_card, 1)

    @staticmethod
    def _create_bar_chart(title: str) -> pg.PlotWidget:
        plot = pg.PlotWidget(title=title)
        plot.setBackground("#1E293B")
        plot.showGrid(x=False, y=True, alpha=0.2)
        plot.setMouseEnabled(x=False, y=False)
        plot.setMenuEnabled(False)
        return plot

    @staticmethod
    def _wrap_chart(plot: pg.PlotWidget) -> QFrame:
        frame = QFrame()
        frame.setObjectName("Card")
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.addWidget(plot)
        return frame

    def apply_theme(self, theme: str) -> None:
        bg = "#1E293B" if theme == "dark" else "#FFFFFF"
        self.proto_chart.setBackground(bg)
        self.channel_chart.setBackground(bg)

    def update_metrics(self, metrics: DashboardMetrics) -> None:
        self.card_networks.set_value(str(metrics.total_networks))
        self.card_aps.set_value(str(metrics.unique_access_points))
        self.card_wpa2.set_value(str(metrics.wpa2_networks))
        self.card_wpa3.set_value(str(metrics.wpa3_networks))
        self.card_open.set_value(str(metrics.open_networks))
        self.card_suspicious.set_value(str(metrics.suspicious_aps))
        self.card_devices.set_value(str(metrics.wireless_devices))
        self.card_alerts.set_value(str(metrics.security_alerts))

        # Update Protocol Bar Chart
        self.proto_chart.clear()
        if metrics.protocol_distribution:
            labels = list(metrics.protocol_distribution.keys())
            values = [metrics.protocol_distribution[k] for k in labels]
            x = list(range(len(labels)))
            bar = pg.BarGraphItem(x=x, height=values, width=0.55, brush="#059669")
            self.proto_chart.addItem(bar)
            self.proto_chart.getAxis("bottom").setTicks([list(zip(x, labels))])

        # Update Channel Congestion Bar Chart
        self.channel_chart.clear()
        if metrics.channel_distribution:
            ch_labels = [f"Ch {c}" for c in metrics.channel_distribution.keys()]
            ch_vals = list(metrics.channel_distribution.values())
            x = list(range(len(ch_labels)))
            bar = pg.BarGraphItem(x=x, height=ch_vals, width=0.55, brush="#FBBF24")
            self.channel_chart.addItem(bar)
            self.channel_chart.getAxis("bottom").setTicks([list(zip(x, ch_labels))])

        # Update Recent Activities
        self.activity_list.clear()
        for log in metrics.recent_activities:
            ts = log.created_at.strftime("%H:%M:%S") if log.created_at else "--:--:--"
            self.activity_list.addItem(f"[{ts}] [{log.module.upper()}] {log.message}")
