"""RF Spectrum & Channel Overlap Visualizer + Audit Session Baseline Drift Diff View."""

from __future__ import annotations

from typing import Callable, List

import pyqtgraph as pg
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from models.entities import AuditSession
from presentation.widgets import KpiCard, SectionHeader, configure_modern_table
from services.session_diff_service import SessionDiffResult
from services.spectrum_service import SpectrumRecommendation

_CURVE_COLORS = ["#059669", "#3B82F6", "#10B981", "#8B5CF6", "#06B6D4", "#EC4899"]


class SpectrumAndDiffView(QWidget):
    """Combined RF Spectrum Overlap Visualizer and Audit Session Baseline Drift Diff."""

    def __init__(
        self,
        on_compare_sessions: Callable[[int, int], SessionDiffResult],
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._on_compare = on_compare_sessions

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        root.addWidget(
            SectionHeader(
                "RF Spectrum & Baseline Drift Analytics",
                "2.4 GHz / 5 GHz channel overlap visualization, best-channel advisor, and session comparison",
            )
        )

        tabs = QTabWidget()

        # --- Tab 1: RF Spectrum & Channel Overlap ---
        spec_tab = QWidget()
        spec_lay = QVBoxLayout(spec_tab)
        spec_lay.setSpacing(10)

        self.rec_banner = QLabel(
            "Run a passive scan to compute 2.4 GHz / 5 GHz channel overlap and best-channel recommendations."
        )
        self.rec_banner.setWordWrap(True)
        self.rec_banner.setStyleSheet(
            "background-color: #059669; color: #FFFFFF; padding: 10px 14px; "
            "border-radius: 8px; font-weight: 700;"
        )
        spec_lay.addWidget(self.rec_banner)

        chart_card = QFrame()
        chart_card.setObjectName("Card")
        cc_lay = QVBoxLayout(chart_card)
        cc_lay.setContentsMargins(10, 10, 10, 10)
        self.spectrum_chart = pg.PlotWidget(title="2.4 GHz Channel Overlap & Signal Envelopes (20 MHz)")
        self.spectrum_chart.setBackground("#1E293B")
        self.spectrum_chart.showGrid(x=True, y=True, alpha=0.2)
        self.spectrum_chart.setLabel("left", "Signal Strength", units="dBm")
        self.spectrum_chart.setLabel("bottom", "2.4 GHz Channel")
        self.spectrum_chart.setXRange(0, 14)
        self.spectrum_chart.setYRange(-100, -20)
        self.spectrum_chart.setMenuEnabled(False)
        cc_lay.addWidget(self.spectrum_chart)
        spec_lay.addWidget(chart_card, 2)

        self.interference_table = QTableWidget()
        configure_modern_table(
            self.interference_table,
            ["Channel", "Band", "Interference Score", "Recommendation"],
        )
        spec_lay.addWidget(self.interference_table, 1)
        tabs.addTab(spec_tab, "RF Spectrum & Channel Overlap")

        # --- Tab 2: Session Baseline Drift Diff ---
        diff_tab = QWidget()
        diff_lay = QVBoxLayout(diff_tab)
        diff_lay.setSpacing(10)

        ctrl_bar = QHBoxLayout()
        self.baseline_combo = QComboBox()
        self.target_combo = QComboBox()
        compare_btn = QPushButton("Compare Sessions")
        compare_btn.clicked.connect(self._handle_compare)
        ctrl_bar.addWidget(QLabel("Baseline:"))
        ctrl_bar.addWidget(self.baseline_combo, 1)
        ctrl_bar.addWidget(QLabel("Target:"))
        ctrl_bar.addWidget(self.target_combo, 1)
        ctrl_bar.addWidget(compare_btn)
        diff_lay.addLayout(ctrl_bar)

        kpi_row = QHBoxLayout()
        self.card_new = KpiCard("New APs", "0", "#FBBF24")
        self.card_removed = KpiCard("Removed APs", "0", "#94A3B8")
        self.card_sec_drift = KpiCard("Security Changes", "0", "#EF4444")
        self.card_risk_delta = KpiCard("Risk Score Delta", "0.0", "#059669")
        for c in (self.card_new, self.card_removed, self.card_sec_drift, self.card_risk_delta):
            kpi_row.addWidget(c)
        diff_lay.addLayout(kpi_row)

        self.diff_table = QTableWidget()
        configure_modern_table(
            self.diff_table,
            ["Change Type", "SSID", "BSSID", "Channel", "Details"],
        )
        diff_lay.addWidget(self.diff_table, 1)
        tabs.addTab(diff_tab, "Session Baseline Drift Diff")

        root.addWidget(tabs, 1)

    def apply_theme(self, theme: str) -> None:
        bg = "#1E293B" if theme == "dark" else "#FFFFFF"
        self.spectrum_chart.setBackground(bg)

    def update_spectrum(self, rec: SpectrumRecommendation) -> None:
        self.rec_banner.setText(rec.summary_text)
        self.spectrum_chart.clear()

        for idx, curve in enumerate(rec.curves_24ghz):
            color = "#FBBF24" if curve.is_rogue else _CURVE_COLORS[idx % len(_CURVE_COLORS)]
            self.spectrum_chart.plot(
                curve.x_channels,
                curve.y_dbm,
                pen=pg.mkPen(color, width=2.2),
                name=f"{curve.ssid} (Ch {curve.channel})",
            )

        sorted_channels = sorted(rec.channel_interference_scores.items())
        self.interference_table.setSortingEnabled(False)
        self.interference_table.setRowCount(len(sorted_channels))
        for r, (ch, score) in enumerate(sorted_channels):
            band = "2.4 GHz" if ch <= 14 else "5 GHz"
            note = ""
            if ch == rec.recommended_24ghz_channel:
                note = "Optimal 2.4 GHz Choice"
            elif ch == rec.recommended_5ghz_channel:
                note = "Optimal 5 GHz Choice"
            vals = [f"Ch {ch}", band, f"{score:.1f}", note]
            for c, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if note:
                    item.setForeground(QColor("#10B981"))
                self.interference_table.setItem(r, c, item)
        self.interference_table.setSortingEnabled(True)
        self.interference_table.resizeColumnsToContents()

    def update_sessions(self, sessions: List[AuditSession]) -> None:
        self.baseline_combo.clear()
        self.target_combo.clear()
        for s in sessions:
            label = f"#{s.id} — {s.title} ({s.authorization_reference})"
            self.baseline_combo.addItem(label, s.id)
            self.target_combo.addItem(label, s.id)
        if len(sessions) >= 2:
            self.baseline_combo.setCurrentIndex(1)
            self.target_combo.setCurrentIndex(0)

    def _handle_compare(self) -> None:
        base_id = self.baseline_combo.currentData()
        targ_id = self.target_combo.currentData()
        if base_id is None or targ_id is None:
            QMessageBox.information(
                self, "Select Sessions", "At least one audit session is required to run a diff."
            )
            return
        result = self._on_compare(int(base_id), int(targ_id))
        self.display_diff(result)

    def display_diff(self, result: SessionDiffResult) -> None:
        self.card_new.set_value(str(len(result.new_aps)))
        self.card_removed.set_value(str(len(result.removed_aps)))
        self.card_sec_drift.set_value(str(len(result.security_changes)))
        sign = "+" if result.risk_score_delta > 0 else ""
        self.card_risk_delta.set_value(f"{sign}{result.risk_score_delta:.1f}")

        rows = []
        for ap in result.new_aps:
            rows.append(("NEW AP", ap.ssid, ap.bssid, str(ap.channel), f"Appeared with {ap.security_protocol} ({ap.signal_dbm} dBm)", "#FBBF24"))
        for ap in result.removed_aps:
            rows.append(("REMOVED AP", ap.ssid, ap.bssid, str(ap.channel), f"No longer observed (was {ap.security_protocol})", "#94A3B8"))
        for chg in result.security_changes:
            col = "#EF4444" if chg.change_type == "Downgrade" else "#10B981"
            rows.append((f"SECURITY {chg.change_type.upper()}", chg.ssid, chg.bssid, "-", f"{chg.baseline_protocol} -> {chg.target_protocol}", col))

        self.diff_table.setSortingEnabled(False)
        self.diff_table.setRowCount(len(rows))
        for r, (ctype, ssid, bssid, ch, detail, color) in enumerate(rows):
            for c, val in enumerate((ctype, ssid, bssid, ch, detail)):
                item = QTableWidgetItem(val)
                item.setForeground(QColor(color))
                self.diff_table.setItem(r, c, item)
        self.diff_table.setSortingEnabled(True)
        self.diff_table.resizeColumnsToContents()
