"""Module 5: Isolated Captive Portal Awareness Lab View."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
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
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from presentation.widgets import SectionHeader, configure_modern_table
from services.awareness_lab_service import AwarenessPortalLabService


class AwarenessLabView(QWidget):
    """Educational captive-portal awareness lab (127.0.0.1 only, synthetic data only)."""

    def __init__(self, lab_service: AwarenessPortalLabService, parent=None) -> None:
        super().__init__(parent)
        self._lab = lab_service
        self._quiz_checks: dict[str, QCheckBox] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        header = SectionHeader(
            "Captive Portal Awareness Lab",
            "Isolated 127.0.0.1 educational sandbox — synthetic tokens only, zero credential collection",
        )
        export_train_btn = QPushButton("Export Training CSV")
        export_train_btn.setProperty("secondary", True)
        export_train_btn.clicked.connect(self._export_training_csv)
        header.action_layout.addWidget(export_train_btn)
        root.addWidget(header)

        warning_banner = QLabel(
            "SAFETY NOTICE: This module runs strictly on localhost (127.0.0.1) for cybersecurity "
            "awareness training. It never collects, logs, or transmits real passwords or third-party credentials."
        )
        warning_banner.setWordWrap(True)
        warning_banner.setStyleSheet(
            "background-color: #FBBF24; color: #0F172A; padding: 10px 14px; "
            "border-radius: 8px; font-weight: 700;"
        )
        root.addWidget(warning_banner)

        # Control bar
        ctrl_card = QFrame()
        ctrl_card.setObjectName("Card")
        ctrl_lay = QHBoxLayout(ctrl_card)
        ctrl_lay.setContentsMargins(14, 10, 14, 10)

        self.scenario_combo = QComboBox()
        for sc in self._lab.scenarios:
            self.scenario_combo.addItem(sc.title, sc.scenario_id)
        self.scenario_combo.currentIndexChanged.connect(self._on_scenario_changed)

        self.start_btn = QPushButton("Start Local Demo Portal")
        self.start_btn.clicked.connect(self._toggle_portal)

        self.open_btn = QPushButton("Open in Browser")
        self.open_btn.setProperty("secondary", True)
        self.open_btn.setEnabled(False)
        self.open_btn.clicked.connect(self._open_portal)

        self.status_lbl = QLabel("Portal Stopped")
        self.status_lbl.setObjectName("PageSubtitle")

        ctrl_lay.addWidget(QLabel("Scenario:"))
        ctrl_lay.addWidget(self.scenario_combo, 2)
        ctrl_lay.addWidget(self.start_btn)
        ctrl_lay.addWidget(self.open_btn)
        ctrl_lay.addWidget(self.status_lbl)
        root.addWidget(ctrl_card)

        # Middle split: Scenario Preview + URL Verification Quiz
        mid_row = QHBoxLayout()

        preview_card = QFrame()
        preview_card.setObjectName("Card")
        prev_lay = QVBoxLayout(preview_card)
        prev_title = QLabel("EDUCATIONAL SCENARIO BRIEFING")
        prev_title.setObjectName("CardTitle")
        self.scenario_details = QTextEdit()
        self.scenario_details.setReadOnly(True)
        prev_lay.addWidget(prev_title)
        prev_lay.addWidget(self.scenario_details)

        quiz_card = QFrame()
        quiz_card.setObjectName("Card")
        quiz_lay = QVBoxLayout(quiz_card)
        quiz_title = QLabel("URL VERIFICATION TRAINING DRILL")
        quiz_title.setObjectName("CardTitle")
        quiz_lay.addWidget(quiz_title)
        quiz_lay.addWidget(QLabel("Check the URLs below that exhibit phishing / captive portal red flags:"))

        self.trainee_input = QLineEdit()
        self.trainee_input.setPlaceholderText("Trainee Label (e.g., Team-Alpha-01)")
        quiz_lay.addWidget(self.trainee_input)

        for sc in self._lab.scenarios:
            cb = QCheckBox(f"{sc.sample_url}")
            self._quiz_checks[sc.scenario_id] = cb
            quiz_lay.addWidget(cb)

        eval_btn = QPushButton("Submit URL Verification Drill")
        eval_btn.clicked.connect(self._submit_quiz)
        quiz_lay.addWidget(eval_btn)
        quiz_lay.addStretch()

        mid_row.addWidget(preview_card, 1)
        mid_row.addWidget(quiz_card, 1)
        root.addLayout(mid_row, 2)

        # Training Session Reports Table
        self.sessions_table = QTableWidget()
        configure_modern_table(
            self.sessions_table,
            ["Trainee Label", "Scenario", "URL Quiz Score", "Synthetic Demo", "Completed (UTC)"],
        )
        root.addWidget(self.sessions_table, 1)

        self._on_scenario_changed()

    def _on_scenario_changed(self) -> None:
        sc_id = self.scenario_combo.currentData()
        sc = self._lab.set_scenario(sc_id)
        red_flags = "\n".join(f"• {r}" for r in sc.red_flags)
        tips = "\n".join(f"• {t}" for t in sc.safe_practices)
        self.scenario_details.setPlainText(
            f"{sc.title} ({sc.category})\n\n"
            f"{sc.description}\n\n"
            f"Sample URL: {sc.sample_url}\n\n"
            f"Red Flags:\n{red_flags}\n\n"
            f"Defensive Best Practices:\n{tips}"
        )

    def _toggle_portal(self) -> None:
        if self._lab.is_running:
            self._lab.stop()
            self.start_btn.setText("Start Local Demo Portal")
            self.open_btn.setEnabled(False)
            self.status_lbl.setText("Portal Stopped")
        else:
            try:
                url = self._lab.start()
                self.start_btn.setText("Stop Local Demo Portal")
                self.open_btn.setEnabled(True)
                self.status_lbl.setText(f"Running on {url}")
            except Exception as exc:
                QMessageBox.critical(self, "Portal Error", f"Could not start local portal: {exc}")

    def _open_portal(self) -> None:
        if self._lab.url:
            QDesktopServices.openUrl(QUrl(self._lab.url))

    def _submit_quiz(self) -> None:
        answers = {sid: cb.isChecked() for sid, cb in self._quiz_checks.items()}
        score, total = self._lab.evaluate_url_quiz(answers)
        label = self.trainee_input.text().strip() or "Awareness Trainee"
        self._lab.record_training_session(
            participant_label=label,
            scenario_title=self._lab.active_scenario.title,
            url_quiz_score=score,
            url_quiz_total=total,
            synthetic_demo_completed=True,
        )
        self.refresh_sessions()
        QMessageBox.information(
            self,
            "URL Verification Score",
            f"Score: {score} / {total}\n\nTraining session recorded (no credentials stored).",
        )

    def refresh_sessions(self) -> None:
        records = self._lab.list_training_sessions()
        self.sessions_table.setRowCount(len(records))
        for idx, rec in enumerate(records):
            vals = [
                rec.participant_label,
                rec.scenario_title,
                f"{rec.url_quiz_score} / {rec.url_quiz_total}",
                "Completed" if rec.synthetic_demo_completed else "Pending",
                rec.completed_at.strftime("%Y-%m-%d %H:%M:%S"),
            ]
            for c, v in enumerate(vals):
                self.sessions_table.setItem(idx, c, QTableWidgetItem(v))
        self.sessions_table.resizeColumnsToContents()

    def _export_training_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Awareness Training Report", "awareness_training_report.csv", "CSV Files (*.csv)"
        )
        if not path:
            return
        try:
            self._lab.export_training_report_csv(Path(path))
            QMessageBox.information(self, "Export Complete", f"Training report saved to:\n{path}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Error", str(exc))
