"""Reusable modern cybersecurity UI widgets for M WiFi Security Lab."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)


class KpiCard(QFrame):
    """Dashboard metric card with title, value, and accent stripe."""

    def __init__(self, title: str, value: str = "0", accent_color: str = "#059669", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumHeight(88)
        self.setStyleSheet(
            f"QFrame#Card {{ border-left: 4px solid {accent_color}; }}"
        )

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        self._title_lbl = QLabel(title)
        self._title_lbl.setObjectName("CardTitle")
        self._value_lbl = QLabel(value)
        self._value_lbl.setObjectName("CardValue")

        layout.addWidget(self._title_lbl)
        layout.addWidget(self._value_lbl)
        layout.addStretch()

    def set_value(self, value: str) -> None:
        self._value_lbl.setText(str(value))


class SectionHeader(QWidget):
    """Consistent page title and subtitle header."""

    def __init__(self, title: str, subtitle: str, parent=None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 8)

        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        title_lbl = QLabel(title)
        title_lbl.setObjectName("PageTitle")
        sub_lbl = QLabel(subtitle)
        sub_lbl.setObjectName("PageSubtitle")
        text_col.addWidget(title_lbl)
        text_col.addWidget(sub_lbl)

        layout.addLayout(text_col)
        layout.addStretch()
        self.action_layout = layout


def configure_modern_table(table: QTableWidget, headers: list[str]) -> None:
    """Apply consistent formatting and behavior to QTableWidget instances."""
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setAlternatingRowColors(True)
    table.setSelectionBehavior(QTableWidget.SelectRows)
    table.setSelectionMode(QTableWidget.SingleSelection)
    table.setEditTriggers(QTableWidget.NoEditTriggers)
    table.verticalHeader().setVisible(False)
    table.setSortingEnabled(True)
    table.horizontalHeader().setStretchLastSection(True)
    table.setWordWrap(False)
    table.setFocusPolicy(Qt.StrongFocus)
