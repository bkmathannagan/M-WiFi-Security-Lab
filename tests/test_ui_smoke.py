"""Offscreen PySide6 smoke tests verifying MainWindow, views, themes, and error handling."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from application.container import ServiceContainer
from presentation.main_window import MainWindow


def test_main_window_launches_and_switches_all_views():
    app = QApplication.instance() or QApplication([])
    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    win = MainWindow(container)
    try:
        assert win.windowTitle().startswith("M WiFi Security Lab")
        assert win.stack.count() == 11

        # Navigate across every sidebar module
        for idx in range(win.stack.count()):
            win._switch_page(idx)
            assert win.stack.currentIndex() == idx

        # Toggle dark <-> light theme cleanly
        win._toggle_theme()
        assert container.settings_repo.get("theme") == "light"
        win._toggle_theme()
        assert container.settings_repo.get("theme") == "dark"

        # Verify authorized session + synchronous refresh updates all views without error
        session = container.audit_service.start_authorized_session(
            title="UI Smoke Audit",
            auditor_name="UI Tester",
            organization="M Designs",
            authorization_reference="AUTH-UI-01",
            scope_description="Offscreen UI smoke test",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=True,
        )
        win._active_session_id = session.id
        container.scanner_service.run_passive_scan(session.id, "mock-wlan0")
        win._refresh_all_views()

        assert win.scanner_view.table.rowCount() >= 8
        assert win.assessment_view.table.rowCount() >= 3
        assert win.device_view.table.rowCount() >= 5
    finally:
        win.close()
        app.processEvents()
