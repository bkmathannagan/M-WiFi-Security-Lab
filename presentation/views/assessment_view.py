"""Module 4: Wireless Security Assessment & Risk Scoring View."""

from __future__ import annotations

from typing import List

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from models.entities import SecurityFinding
from presentation.widgets import KpiCard, SectionHeader, configure_modern_table
from security.compliance_mapper import ComplianceMapper


class AssessmentView(QWidget):
    """Displays passive wireless risk scores, findings, explanations, and mitigations."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._findings: List[SecurityFinding] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Wireless Security Assessment",
            "Passive configuration posture evaluation — findings reflect passive observations only",
        )
        root.addWidget(header)

        kpi_row = QHBoxLayout()
        self.card_risk = KpiCard("Overall Risk Score", "0 / 100", "#FBBF24")
        self.card_crit = KpiCard("Critical Findings", "0", "#EF4444")
        self.card_high = KpiCard("High Findings", "0", "#F97316")
        self.card_med = KpiCard("Medium / Low", "0", "#3B82F6")
        for c in (self.card_risk, self.card_crit, self.card_high, self.card_med):
            kpi_row.addWidget(c)
        root.addLayout(kpi_row)

        self.table = QTableWidget()
        configure_modern_table(
            self.table,
            ["Code", "Severity", "Risk Score", "Category", "Title", "Compliance Controls", "Evidence", "Assessed (UTC)"],
        )
        self.table.itemSelectionChanged.connect(self._on_row_selected)
        root.addWidget(self.table, 2)

        detail_card = QFrame()
        detail_card.setObjectName("Card")
        detail_lay = QVBoxLayout(detail_card)
        detail_lay.setContentsMargins(14, 10, 14, 10)
        lbl = QLabel("FINDING EXPLANATION & RECOMMENDED MITIGATION")
        lbl.setObjectName("CardTitle")
        self.detail_box = QTextEdit()
        self.detail_box.setReadOnly(True)
        self.detail_box.setMaximumHeight(135)
        self.detail_box.setPlaceholderText("Select a finding above to inspect full passive evidence and mitigation steps...")
        detail_lay.addWidget(lbl)
        detail_lay.addWidget(self.detail_box)
        root.addWidget(detail_card, 1)

    def update_findings(self, findings: List[SecurityFinding], overall_score: float) -> None:
        self._findings = list(findings)
        crit = sum(1 for f in findings if f.severity == "Critical")
        high = sum(1 for f in findings if f.severity == "High")
        med_low = sum(1 for f in findings if f.severity in ("Medium", "Low"))

        self.card_risk.set_value(f"{overall_score:.1f} / 100")
        self.card_crit.set_value(str(crit))
        self.card_high.set_value(str(high))
        self.card_med.set_value(str(med_low))

        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(self._findings))
        for idx, f in enumerate(self._findings):
            comp = ComplianceMapper.map_finding(f)
            vals = [
                f.finding_code,
                f.severity,
                f"{f.risk_score:.1f}",
                f.category,
                f.title,
                comp.as_compact_string(),
                f.evidence_type,
                f.assessed_at.strftime("%Y-%m-%d %H:%M:%S") if f.assessed_at else "",
            ]
            for c, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if f.severity == "Critical":
                    item.setForeground(QColor("#EF4444"))
                elif f.severity == "High":
                    item.setForeground(QColor("#FBBF24"))
                elif f.severity == "Info":
                    item.setForeground(QColor("#10B981"))
                self.table.setItem(idx, c, item)
        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()

    def _on_row_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._findings):
            return
        code = self.table.item(row, 0).text()
        title = self.table.item(row, 4).text()
        match = next((f for f in self._findings if f.finding_code == code and f.title == title), None)
        if match:
            comp = ComplianceMapper.map_finding(match)
            self.detail_box.setPlainText(
                f"Finding: {match.title} ({match.severity} — Risk {match.risk_score}/100)\n"
                f"Evidence Type: {match.evidence_type}\n"
                f"Compliance Mapping:\n"
                f"  • NIST SP 800-153: {comp.nist_800_153}\n"
                f"  • CIS Controls v8: {comp.cis_v8}\n"
                f"  • PCI-DSS v4.0:    {comp.pci_dss_v4}\n\n"
                f"Explanation:\n{match.explanation}\n\n"
                f"Recommended Mitigation:\n{match.recommendation}"
            )
