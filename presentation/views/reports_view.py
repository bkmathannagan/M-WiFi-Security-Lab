"""Module 8: Professional Audit Reports View (PDF, Excel, CSV)."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List

from PySide6.QtWidgets import (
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

from models.entities import Report
from presentation.widgets import SectionHeader, configure_modern_table


class ReportsView(QWidget):
    """Generates and tracks professional PDF, Excel, and CSV wireless audit reports."""

    def __init__(
        self,
        on_generate: Callable[[str, Path, str], None],
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._on_generate = on_generate

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Audit Reports",
            "Export executive and technical wireless security audit reports in PDF, Excel, and CSV",
        )
        root.addWidget(header)

        gen_card = QFrame()
        gen_card.setObjectName("Card")
        gen_lay = QHBoxLayout(gen_card)
        gen_lay.setContentsMargins(14, 12, 14, 12)

        self.title_input = QLineEdit("M WiFi Security Lab — Authorized Wireless Audit Report")
        pdf_btn = QPushButton("Generate PDF Report")
        pdf_btn.clicked.connect(lambda: self._export("PDF", "PDF Files (*.pdf)", "audit_report.pdf"))

        xls_btn = QPushButton("Generate Excel (.xlsx)")
        xls_btn.setProperty("secondary", True)
        xls_btn.clicked.connect(lambda: self._export("EXCEL", "Excel Files (*.xlsx)", "audit_report.xlsx"))

        csv_btn = QPushButton("Generate CSV")
        csv_btn.setProperty("secondary", True)
        csv_btn.clicked.connect(lambda: self._export("CSV", "CSV Files (*.csv)", "audit_report.csv"))

        html_btn = QPushButton("Generate HTML")
        html_btn.setProperty("secondary", True)
        html_btn.clicked.connect(lambda: self._export("HTML", "HTML Files (*.html)", "audit_report.html"))

        gen_lay.addWidget(QLabel("Report Title:"))
        gen_lay.addWidget(self.title_input, 2)
        gen_lay.addWidget(pdf_btn)
        gen_lay.addWidget(xls_btn)
        gen_lay.addWidget(csv_btn)
        gen_lay.addWidget(html_btn)
        root.addWidget(gen_card)

        self.table = QTableWidget()
        configure_modern_table(
            self.table,
            ["ID", "Format", "Title", "Findings", "Risk Score", "Generated (UTC)", "File Path"],
        )
        root.addWidget(self.table, 1)

    def update_reports(self, reports: List[Report]) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(reports))
        for idx, rep in enumerate(reports):
            vals = [
                str(rep.id),
                rep.report_format,
                rep.title,
                str(rep.findings_count),
                f"{rep.overall_risk_score:.1f}",
                rep.generated_at.strftime("%Y-%m-%d %H:%M:%S") if rep.generated_at else "",
                rep.file_path,
            ]
            for c, val in enumerate(vals):
                self.table.setItem(idx, c, QTableWidgetItem(val))
        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()

    def _export(self, fmt: str, file_filter: str, default_name: str) -> None:
        path, _ = QFileDialog.getSaveFileName(self, f"Save {fmt} Audit Report", default_name, file_filter)
        if not path:
            return
        try:
            self._on_generate(fmt, Path(path), self.title_input.text().strip())
            QMessageBox.information(self, "Report Generated", f"{fmt} audit report saved to:\n{path}")
        except Exception as exc:
            QMessageBox.critical(self, "Report Generation Failed", str(exc))
