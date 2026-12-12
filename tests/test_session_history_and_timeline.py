"""Automated tests for Session History Switcher, AP RSSI Timeline, and Critical Alert Notifications."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from application.container import ServiceContainer
from presentation.main_window import MainWindow


def test_session_switcher_rssi_timeline_and_critical_alert_dedup():
    app = QApplication.instance() or QApplication([])
    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    win = MainWindow(container)
    try:
        # Create two distinct authorized sessions
        s1 = container.audit_service.start_authorized_session(
            title="Morning Audit",
            auditor_name="Auditor A",
            organization="M Designs",
            authorization_reference="AUTH-AM-01",
            scope_description="Morning lab sweep",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=True,
        )
        # Run 3 passive scan cycles on Session 1 to build RSSI time series
        for _ in range(3):
            res1 = container.scanner_service.run_passive_scan(s1.id, "mock-wlan0")

        s2 = container.audit_service.start_authorized_session(
            title="Afternoon Audit",
            auditor_name="Auditor B",
            organization="M Designs",
            authorization_reference="AUTH-PM-02",
            scope_description="Afternoon lab sweep",
            interface_name="mock-wlan1",
            mode="mock",
            confirmed_passive_only=True,
        )
        container.scanner_service.run_passive_scan(s2.id, "mock-wlan1")

        # Reload session switcher and verify both sessions appear
        win._reload_session_selector(select_session_id=s1.id)
        assert win.session_combo.count() == 2
        assert win._active_session_id == s1.id
        win._refresh_all_views()

        # Verify AP RSSI history has 3 chronological samples
        first_ap = res1.access_points[0]
        history = container.obs_repo.list_for_ap(s1.id, first_ap.id)
        assert len(history) == 3

        # Select row 0 in ScannerView and verify timeline updates
        win.scanner_view.table.selectRow(0)
        win.scanner_view._on_selection_changed()
        assert "Samples: 3" in win.scanner_view.timeline_stats.text()

        # Switch to Session 2 via the session combo
        s2_idx = next(
            i for i in range(win.session_combo.count()) if win.session_combo.itemData(i) == s2.id
        )
        win.session_combo.setCurrentIndex(s2_idx)
        assert win._active_session_id == s2.id

        # Verify critical alert notification deduplication
        initial_notifs = win.notif_list.count()
        win._notify_critical_alerts(res1.alerts)
        after_first = win.notif_list.count()
        assert after_first > initial_notifs
        win._notify_critical_alerts(res1.alerts)
        assert win.notif_list.count() == after_first  # No duplicate spam
    finally:
        win.close()
        app.processEvents()
