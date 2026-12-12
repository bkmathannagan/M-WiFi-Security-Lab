"""Automated tests for v1.3: HTML Report, Multi-Chart PDF, Training CSV, Session Diff, and RF Spectrum."""

from __future__ import annotations

from pathlib import Path

from application.container import ServiceContainer
from models.entities import AccessPoint


def test_html_report_multi_chart_pdf_and_training_csv(tmp_path: Path):
    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    try:
        container.audit_service.seed_sample_approved_aps_if_empty()
        session = container.audit_service.start_authorized_session(
            title="v1.3 Report Verification",
            auditor_name="M Designs Lead",
            organization="M Designs",
            authorization_reference="AUTH-V13-01",
            scope_description="Reporting verification lab",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=True,
        )
        container.scanner_service.run_passive_scan(session.id, "mock-wlan0")

        # Interactive HTML Report
        html_path = tmp_path / "interactive_report.html"
        html_rec = container.report_service.generate_html(session.id, html_path)
        assert html_rec.report_format == "HTML"
        content = html_path.read_text(encoding="utf-8")
        assert "M WiFi Security Lab — Interactive Audit Report" in content
        assert "function filterAPs()" in content
        assert "MDesigns-Corp" in content

        # Multi-Chart PDF Report
        pdf_path = tmp_path / "multichart_report.pdf"
        pdf_rec = container.report_service.generate_pdf(session.id, pdf_path)
        assert pdf_rec.report_format == "PDF"
        assert pdf_path.read_bytes().startswith(b"%PDF")
        assert pdf_path.stat().st_size > 3000

        # Awareness Lab Training CSV Export
        container.awareness_lab.record_training_session(
            participant_label="BlueTeam-01",
            scenario_title="URL & Domain Verification Drill",
            url_quiz_score=3,
            url_quiz_total=3,
            synthetic_demo_completed=True,
        )
        train_csv = container.awareness_lab.export_training_report_csv(tmp_path / "training.csv")
        csv_text = train_csv.read_text(encoding="utf-8")
        assert "BlueTeam-01" in csv_text
        assert "URL & Domain Verification Drill" in csv_text
    finally:
        container.shutdown()


def test_session_diff_detects_new_removed_and_security_downgrade():
    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    try:
        s1 = container.audit_service.start_authorized_session(
            title="Baseline",
            auditor_name="Auditor",
            organization="M Designs",
            authorization_reference="AUTH-BASE",
            scope_description="Baseline sweep",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=True,
        )
        s2 = container.audit_service.start_authorized_session(
            title="Target",
            auditor_name="Auditor",
            organization="M Designs",
            authorization_reference="AUTH-TARG",
            scope_description="Follow-up sweep",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=True,
        )

        # Populate Baseline: AP-A (WPA3) + AP-B (WPA2)
        n1a = container.network_repo.upsert(s1.id, "CorpA", False, "WPA3", "AES-GCMP", "5 GHz")
        n1b = container.network_repo.upsert(s1.id, "GuestB", False, "WPA2", "AES-CCMP", "2.4 GHz")
        container.ap_repo.upsert(s1.id, n1a.id, "00:1A:2B:00:00:01", "CorpA", "Cisco", 36, 5180, -45, 100, "AES-GCMP", "WPA3")
        container.ap_repo.upsert(s1.id, n1b.id, "00:1A:2B:00:00:02", "GuestB", "Cisco", 6, 2437, -60, 80, "AES-CCMP", "WPA2")

        # Populate Target: AP-A downgraded to OPEN, AP-B removed, AP-C newly appeared
        n2a = container.network_repo.upsert(s2.id, "CorpA", False, "OPEN", "None", "5 GHz")
        n2c = container.network_repo.upsert(s2.id, "RogueC", False, "OPEN", "None", "2.4 GHz")
        container.ap_repo.upsert(s2.id, n2a.id, "00:1A:2B:00:00:01", "CorpA", "Cisco", 36, 5180, -42, 100, "None", "OPEN")
        container.ap_repo.upsert(s2.id, n2c.id, "DE:AD:B0:00:00:03", "RogueC", "Unknown", 1, 2412, -38, 100, "None", "OPEN")

        diff = container.session_diff_service.compare(s1.id, s2.id)
        assert len(diff.new_aps) == 1 and diff.new_aps[0].bssid == "DE:AD:B0:00:00:03"
        assert len(diff.removed_aps) == 1 and diff.removed_aps[0].bssid == "00:1A:2B:00:00:02"
        assert len(diff.security_changes) == 1
        assert diff.security_changes[0].change_type == "Downgrade"
        assert diff.security_changes[0].baseline_protocol == "WPA3"
        assert diff.security_changes[0].target_protocol == "OPEN"
    finally:
        container.shutdown()


def test_spectrum_analysis_recommends_least_congested_non_overlapping_channel():
    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    try:
        # Crowd channels 1 and 6 heavily; leave channel 11 empty
        aps = [
            AccessPoint(id=1, network_id=1, audit_session_id=1, bssid="00:1A:2B:00:00:01", ssid="A", vendor="Cisco", channel=1, frequency_mhz=2412, signal_dbm=-40, signal_quality=100, encryption_type="AES", security_protocol="WPA3"),
            AccessPoint(id=2, network_id=1, audit_session_id=1, bssid="00:1A:2B:00:00:02", ssid="B", vendor="Cisco", channel=6, frequency_mhz=2437, signal_dbm=-38, signal_quality=100, encryption_type="AES", security_protocol="WPA2"),
            AccessPoint(id=3, network_id=1, audit_session_id=1, bssid="00:1A:2B:00:00:03", ssid="C", vendor="Cisco", channel=6, frequency_mhz=2437, signal_dbm=-45, signal_quality=100, encryption_type="AES", security_protocol="WPA2"),
        ]
        rec = container.spectrum_service.analyze(aps)
        assert rec.recommended_24ghz_channel == 11
        assert len(rec.curves_24ghz) == 3
        assert len(rec.curves_24ghz[0].x_channels) == 25
    finally:
        container.shutdown()
