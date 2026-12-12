"""Main PySide6 Desktop Window with sidebar navigation, QThread scan worker, and notification center."""

from __future__ import annotations

from pathlib import Path
import threading
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QStyle,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from application.container import ServiceContainer
from presentation.dialogs import AuthorizationDialog
from presentation.themes import get_stylesheet
from presentation.views.assessment_view import AssessmentView
from presentation.views.awareness_lab_view import AwarenessLabView
from presentation.views.dashboard_view import DashboardView
from presentation.views.device_traffic_view import DeviceMonitorView, TrafficMonitorView
from presentation.views.reports_view import ReportsView
from presentation.views.rogue_ap_view import RogueAPView
from presentation.views.scanner_view import ScannerView
from presentation.views.settings_about_view import AboutView, SettingsView
from presentation.views.spectrum_diff_view import SpectrumAndDiffView
from utils.logging_config import get_logger

logger = get_logger("presentation.main_window")


class PassiveScanWorker(QThread):
    """Background worker executing passive wireless scan off the UI thread."""

    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, container: ServiceContainer, session_id: int, interface: str) -> None:
        super().__init__()
        self._container = container
        self._session_id = session_id
        self._interface = interface

    def run(self) -> None:
        try:
            result = self._container.scanner_service.run_passive_scan(
                self._session_id, self._interface
            )
            self.completed.emit(result)
        except Exception as exc:
            logger.exception("Passive scan worker error")
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    """Main desktop shell for M WiFi Security Lab (Powered by M Designs)."""

    def __init__(self, container: ServiceContainer) -> None:
        super().__init__()
        self._container = container
        self._active_session_id: Optional[int] = None
        self._active_interface: str = ""
        self._scan_worker: Optional[PassiveScanWorker] = None
        self._nav_buttons: List[QPushButton] = []
        self._notified_alert_ids: set[int] = set()
        self._tray_icon: Optional[QSystemTrayIcon] = None

        self.setWindowTitle("M WiFi Security Lab — Powered by M Designs")
        self.resize(1340, 840)

        self._container.audit_service.seed_sample_approved_aps_if_empty()

        self._build_ui()
        self._init_system_tray()
        self._apply_current_theme()
        self._load_initial_state()

        self._auto_timer = QTimer(self)
        self._auto_timer.timeout.connect(self._run_scan_if_authorized)

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)
        side_lay = QVBoxLayout(sidebar)
        side_lay.setContentsMargins(14, 18, 14, 16)
        side_lay.setSpacing(6)

        brand_title = QLabel("M WiFi Security Lab")
        brand_title.setObjectName("BrandTitle")
        brand_sub = QLabel("Wireless Security Auditing\nPowered by M Designs")
        brand_sub.setObjectName("BrandTagline")
        side_lay.addWidget(brand_title)
        side_lay.addWidget(brand_sub)
        side_lay.addSpacing(14)

        nav_items = [
            "Dashboard",
            "Wi-Fi Scanner",
            "Spectrum & Diff",
            "Rogue AP Detection",
            "Security Assessment",
            "Awareness Portal Lab",
            "Device Monitor",
            "Traffic Monitor",
            "Audit Reports",
            "Settings",
            "About",
        ]
        for idx, label in enumerate(nav_items):
            btn = QPushButton(label)
            btn.setProperty("nav", True)
            btn.setProperty("active", idx == 0)
            btn.clicked.connect(lambda _checked=False, i=idx: self._switch_page(i))
            side_lay.addWidget(btn)
            self._nav_buttons.append(btn)

        side_lay.addStretch()
        self.provider_badge = QLabel(f"Provider: {self._container.provider.provider_name.upper()}")
        self.provider_badge.setObjectName("BrandTagline")
        side_lay.addWidget(self.provider_badge)
        outer.addWidget(sidebar)

        # Right area: TopBar + Main Stack + Notification Drawer
        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        top_bar = QFrame()
        top_bar.setObjectName("TopBar")
        top_bar.setFixedHeight(56)
        top_lay = QHBoxLayout(top_bar)
        top_lay.setContentsMargins(20, 8, 20, 8)

        self.session_combo = QComboBox()
        self.session_combo.setMinimumWidth(290)
        self.session_combo.setToolTip("Switch between persisted authorized audit sessions")
        self.session_combo.currentIndexChanged.connect(self._on_session_selected)

        self.auth_btn = QPushButton("New Authorized Audit")
        self.auth_btn.clicked.connect(self._prompt_authorization)

        self.auto_scan_btn = QPushButton("Auto-Monitor: OFF")
        self.auto_scan_btn.setProperty("secondary", True)
        self.auto_scan_btn.setEnabled(False)
        self.auto_scan_btn.clicked.connect(self._toggle_auto_monitor)

        self.theme_btn = QPushButton("Toggle Theme")
        self.theme_btn.setProperty("secondary", True)
        self.theme_btn.clicked.connect(self._toggle_theme)

        self.notif_btn = QPushButton("Notifications (0)")
        self.notif_btn.setProperty("secondary", True)
        self.notif_btn.clicked.connect(self._toggle_notifications)

        top_lay.addWidget(QLabel("Session:"))
        top_lay.addWidget(self.session_combo)
        top_lay.addStretch()
        top_lay.addWidget(self.auth_btn)
        top_lay.addWidget(self.auto_scan_btn)
        top_lay.addWidget(self.theme_btn)
        top_lay.addWidget(self.notif_btn)
        right_col.addWidget(top_bar)

        # Workspace + collapsible notification drawer
        body_row = QHBoxLayout()
        body_row.setContentsMargins(0, 0, 0, 0)
        body_row.setSpacing(0)

        self.stack = QStackedWidget()
        self.dashboard_view = DashboardView()
        self.scanner_view = ScannerView(
            self._run_scan_if_authorized,
            self._export_scanner_csv,
            self._fetch_ap_history,
        )
        self.spectrum_diff_view = SpectrumAndDiffView(self._container.session_diff_service.compare)
        self.rogue_view = RogueAPView(
            self._add_approved_ap,
            self._delete_approved_ap,
            self._ack_alert,
            self._export_siem_alerts,
        )
        self.assessment_view = AssessmentView()
        self.awareness_view = AwarenessLabView(self._container.awareness_lab)
        self.device_view = DeviceMonitorView(self._purge_expired_devices)
        self.traffic_view = TrafficMonitorView(self._export_traffic_csv)
        self.reports_view = ReportsView(self._generate_report)
        self.settings_view = SettingsView(self._save_settings, self._import_oui_file)
        self.about_view = AboutView()

        for view in (
            self.dashboard_view,
            self.scanner_view,
            self.spectrum_diff_view,
            self.rogue_view,
            self.assessment_view,
            self.awareness_view,
            self.device_view,
            self.traffic_view,
            self.reports_view,
            self.settings_view,
            self.about_view,
        ):
            self.stack.addWidget(view)

        body_row.addWidget(self.stack, 1)

        self.notif_drawer = QFrame()
        self.notif_drawer.setObjectName("Card")
        self.notif_drawer.setFixedWidth(290)
        self.notif_drawer.setVisible(False)
        nd_lay = QVBoxLayout(self.notif_drawer)
        nd_title = QLabel("NOTIFICATION CENTER")
        nd_title.setObjectName("CardTitle")
        self.notif_list = QListWidget()
        nd_lay.addWidget(nd_title)
        nd_lay.addWidget(self.notif_list)
        body_row.addWidget(self.notif_drawer)

        right_col.addLayout(body_row, 1)
        outer.addLayout(right_col, 1)

    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _init_system_tray(self) -> None:
        """Initialize optional OS system tray icon for Critical Rogue AP desktop notifications."""
        if QSystemTrayIcon.isSystemTrayAvailable():
            icon = self.style().standardIcon(QStyle.SP_MessageBoxInformation)
            self._tray_icon = QSystemTrayIcon(icon, self)
            self._tray_icon.setToolTip("M WiFi Security Lab — Passive Monitor")
            self._tray_icon.show()

    def _notify_critical_alerts(self, alerts) -> None:
        """Send native desktop toast notifications for newly detected Critical Rogue AP alerts."""
        new_critical = [
            a
            for a in alerts
            if a.status == "open" and a.severity == "Critical" and a.id not in self._notified_alert_ids
        ]
        if not new_critical:
            return
        for alert in new_critical:
            self._notified_alert_ids.add(alert.id)
            self._push_notification(f"[CRITICAL] {alert.title}")
        if self._tray_icon is not None and self._tray_icon.supportsMessages():
            lead = new_critical[0]
            extra = f" (+{len(new_critical) - 1} more)" if len(new_critical) > 1 else ""
            self._tray_icon.showMessage(
                "M WiFi Security Lab — Critical Rogue AP Alert",
                f"{lead.title}{extra}",
                QSystemTrayIcon.Warning,
                6000,
            )

        # Optional non-blocking outbound SOC webhook delivery
        webhook_enabled = bool(self._container.settings_repo.get("soc_webhook_enabled", False))
        webhook_url = str(self._container.settings_repo.get("soc_webhook_url", "") or "").strip()
        if webhook_enabled and webhook_url:
            for alert in new_critical:
                threading.Thread(
                    target=self._container.soc_alert_service.send_webhook_alert,
                    args=(webhook_url, alert),
                    daemon=True,
                ).start()

    def _apply_current_theme(self) -> None:
        theme = str(self._container.settings_repo.get("theme", "dark"))
        self.setStyleSheet(get_stylesheet(theme))
        self.dashboard_view.apply_theme(theme)
        self.scanner_view.apply_theme(theme)
        self.spectrum_diff_view.apply_theme(theme)
        self.traffic_view.apply_theme(theme)

    def _toggle_theme(self) -> None:
        current = str(self._container.settings_repo.get("theme", "dark"))
        next_theme = "light" if current == "dark" else "dark"
        self._container.settings_repo.set("theme", next_theme, "str", "appearance")
        self._apply_current_theme()
        self.settings_view.load_settings(self._container.settings_repo.get_all())

    def _toggle_notifications(self) -> None:
        self.notif_drawer.setVisible(not self.notif_drawer.isVisible())

    def _push_notification(self, text: str) -> None:
        self.notif_list.insertItem(0, text)
        self.notif_btn.setText(f"Notifications ({self.notif_list.count()})")

    def _load_initial_state(self) -> None:
        self.settings_view.load_settings(self._container.settings_repo.get_all())
        self.settings_view.set_oui_count(self._container.oui_lookup.entry_count)
        self._reload_session_selector()
        self.rogue_view.update_data([], self._container.approved_ap_repo.list_active())
        self.reports_view.update_reports(self._container.report_repo.list_all())
        self._refresh_all_views()

    def _reload_session_selector(self, select_session_id: Optional[int] = None) -> None:
        """Populate top-bar session switcher with persisted SQLite audit sessions."""
        sessions = self._container.session_repo.list_recent(limit=30)
        self.session_combo.blockSignals(True)
        self.session_combo.clear()
        if not sessions:
            self.session_combo.addItem("No Audit Sessions — Click 'New Authorized Audit'", None)
            self._active_session_id = None
            self.auto_scan_btn.setEnabled(False)
        else:
            target_idx = 0
            for idx, s in enumerate(sessions):
                label = f"#{s.id} — {s.title} (Ref: {s.authorization_reference})"
                self.session_combo.addItem(label, s.id)
                if select_session_id is not None and s.id == select_session_id:
                    target_idx = idx
            self.session_combo.setCurrentIndex(target_idx)
            chosen = sessions[target_idx]
            self._active_session_id = chosen.id
            self._active_interface = chosen.interface_name
            self.auto_scan_btn.setEnabled(True)
        self.session_combo.blockSignals(False)
        self.spectrum_diff_view.update_sessions(sessions)

    def _on_session_selected(self, index: int) -> None:
        if index < 0:
            return
        sid = self.session_combo.itemData(index)
        if sid is None:
            return
        session_obj = self._container.session_repo.get_by_id(int(sid))
        if session_obj is None:
            return
        self._active_session_id = session_obj.id
        self._active_interface = session_obj.interface_name
        self.auto_scan_btn.setEnabled(True)
        self._refresh_all_views()
        self._push_notification(f"Switched view to Audit Session #{session_obj.id}: {session_obj.title}")

    def _fetch_ap_history(self, access_point_id: int):
        if self._active_session_id is None:
            return []
        return self._container.obs_repo.list_for_ap(self._active_session_id, access_point_id)

    def _prompt_authorization(self) -> None:
        ifaces = [i.name for i in self._container.provider.list_interfaces()] or ["mock-wlan0"]
        dlg = AuthorizationDialog(
            default_auditor=str(self._container.settings_repo.get("default_auditor_name", "M Designs Auditor")),
            default_org=str(self._container.settings_repo.get("default_organization", "M Designs")),
            interfaces=ifaces,
            parent=self,
        )
        if not dlg.exec():
            return

        vals = dlg.get_values()
        try:
            session = self._container.audit_service.start_authorized_session(
                title=vals["title"],
                auditor_name=vals["auditor_name"],
                organization=vals["organization"],
                authorization_reference=vals["authorization_reference"],
                scope_description=vals["scope_description"],
                interface_name=vals["interface_name"],
                mode=self._container.provider.provider_name,
                confirmed_passive_only=vals["confirmed_passive_only"],
            )
            self._active_session_id = session.id
            self._active_interface = vals["interface_name"]
            self._reload_session_selector(select_session_id=session.id)
            self._push_notification(f"Authorized audit #{session.id} started on {self._active_interface}.")
            self._run_scan_if_authorized()
        except Exception as exc:
            QMessageBox.critical(self, "Authorization Error", str(exc))

    def _run_scan_if_authorized(self) -> None:
        if self._active_session_id is None:
            self._prompt_authorization()
            return
        if self._scan_worker is not None and self._scan_worker.isRunning():
            return

        self.scanner_view.scan_btn.setEnabled(False)
        self.scanner_view.scan_btn.setText("Scanning...")
        self._scan_worker = PassiveScanWorker(
            self._container, self._active_session_id, self._active_interface
        )
        self._scan_worker.completed.connect(self._on_scan_completed)
        self._scan_worker.failed.connect(self._on_scan_failed)
        self._scan_worker.start()

    def _on_scan_completed(self, result) -> None:
        self.scanner_view.scan_btn.setEnabled(True)
        self.scanner_view.scan_btn.setText("Run Passive Scan")
        self._refresh_all_views()
        self._notify_critical_alerts(result.alerts)
        open_alerts = sum(1 for a in result.alerts if a.status == "open")
        self._push_notification(
            f"Passive scan: {len(result.access_points)} APs, {open_alerts} open alerts, "
            f"risk {result.assessment.overall_risk_score}/100."
        )

    def _on_scan_failed(self, err: str) -> None:
        self.scanner_view.scan_btn.setEnabled(True)
        self.scanner_view.scan_btn.setText("Run Passive Scan")
        QMessageBox.warning(self, "Passive Scan Error", err)

    def _toggle_auto_monitor(self) -> None:
        if self._auto_timer.isActive():
            self._auto_timer.stop()
            self.auto_scan_btn.setText("Auto-Monitor: OFF")
        else:
            interval_ms = max(3, int(self._container.settings_repo.get("scan_interval_seconds", 10))) * 1000
            self._auto_timer.start(interval_ms)
            self.auto_scan_btn.setText("Auto-Monitor: ON")

    def _refresh_all_views(self) -> None:
        sid = self._active_session_id
        metrics = self._container.audit_service.get_dashboard_metrics(sid)
        self.dashboard_view.update_metrics(metrics)

        if sid is not None:
            aps = self._container.ap_repo.list_by_session(sid)
            alerts = self._container.alert_repo.list_by_session(sid)
            findings = self._container.finding_repo.list_by_session(sid)
            self.scanner_view.set_access_points(aps)
            self.spectrum_diff_view.update_spectrum(self._container.spectrum_service.analyze(aps))
            self.rogue_view.update_data(alerts, self._container.approved_ap_repo.list_active())
            self.assessment_view.update_findings(findings, metrics.overall_risk_score)
            self.device_view.update_devices(
                self._container.device_traffic_service.list_devices_with_network(sid)
            )
            self.traffic_view.update_analytics(
                self._container.device_traffic_service.get_traffic_analytics(sid)
            )
        self.reports_view.update_reports(self._container.report_repo.list_all())

    def _add_approved_ap(self, data: dict) -> None:
        self._container.approved_ap_repo.add_or_update(**data)
        self._push_notification(f"Added approved AP: {data['ssid']} ({data['bssid']})")
        self._refresh_all_views()

    def _delete_approved_ap(self, approved_id: int) -> None:
        self._container.approved_ap_repo.delete(approved_id)
        self._refresh_all_views()

    def _ack_alert(self, alert_id: int) -> None:
        self._container.alert_repo.acknowledge(alert_id)
        self._refresh_all_views()

    def _export_siem_alerts(self, fmt: str, path: Path) -> None:
        if self._active_session_id is None:
            raise ValueError("Start or select an authorized audit session before exporting SIEM alerts.")
        if fmt == "CEF":
            self._container.soc_alert_service.export_alerts_cef(self._active_session_id, path)
        else:
            self._container.soc_alert_service.export_alerts_json(self._active_session_id, path)
        self._push_notification(f"Exported SIEM {fmt} alerts to {path.name}")

    def _purge_expired_devices(self) -> int:
        removed = self._container.device_traffic_service.purge_expired_devices()
        self._refresh_all_views()
        return removed

    def _export_scanner_csv(self, path: Path) -> None:
        if self._active_session_id is None:
            raise ValueError("Start an authorized audit session before exporting scan data.")
        self._container.scanner_service.export_access_points_csv(self._active_session_id, path)

    def _export_traffic_csv(self, path: Path) -> None:
        if self._active_session_id is None:
            raise ValueError("Start an authorized audit session before exporting traffic data.")
        self._container.device_traffic_service.export_traffic_report_csv(self._active_session_id, path)

    def _generate_report(self, fmt: str, path: Path, title: str) -> None:
        if self._active_session_id is None:
            raise ValueError("Start an authorized audit session before generating a report.")
        if fmt == "PDF":
            self._container.report_service.generate_pdf(self._active_session_id, path, title)
        elif fmt == "EXCEL":
            self._container.report_service.generate_excel(self._active_session_id, path, title)
        elif fmt == "HTML":
            self._container.report_service.generate_html(self._active_session_id, path, title)
        else:
            self._container.report_service.generate_csv(self._active_session_id, path, title)
        self._push_notification(f"Generated {fmt} audit report: {path.name}")
        self._refresh_all_views()

    def _save_settings(self, payload: Dict[str, Any]) -> None:
        for key, value in payload.items():
            self._container.settings_repo.set(key, value)
        active_prov = self._container.switch_provider(str(payload["scan_provider"]))
        self.provider_badge.setText(f"Provider: {active_prov.upper()}")
        self._apply_current_theme()

    def _import_oui_file(self, path: Path) -> int:
        loaded = self._container.import_oui_database(path)
        self.settings_view.set_oui_count(self._container.oui_lookup.entry_count)
        self._push_notification(f"Imported {loaded:,} IEEE OUI vendor prefixes.")
        return loaded

    def closeEvent(self, event) -> None:
        self._auto_timer.stop()
        if self._tray_icon is not None:
            self._tray_icon.hide()
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.wait(2000)
        self._container.shutdown()
        super().closeEvent(event)
