"""End-to-end tests for ServiceContainer, authorization gate, scanning, and PDF/Excel/CSV reporting."""

from __future__ import annotations

from pathlib import Path

import openpyxl
import pytest

from application.container import ServiceContainer
from security.authorization import AuthorizationError


@pytest.fixture()
def container():
    c = ServiceContainer(db_path=":memory:", provider_mode="mock")
    yield c
    c.shutdown()


def test_authorization_gate_blocks_unconfirmed_audit(container):
    with pytest.raises(AuthorizationError):
        container.audit_service.start_authorized_session(
            title="Unauthorized Test",
            auditor_name="Tester",
            organization="M Designs",
            authorization_reference="REF-1",
            scope_description="Lab Scope",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=False,
        )

    with pytest.raises(AuthorizationError):
        container.scanner_service.run_passive_scan(audit_session_id=9999)


def test_full_passive_scan_and_all_report_formats(container, tmp_path: Path):
    container.audit_service.seed_sample_approved_aps_if_empty()
    session = container.audit_service.start_authorized_session(
        title="Full Integration Audit",
        auditor_name="M Designs Lead",
        organization="M Designs",
        authorization_reference="AUTH-INT-2026",
        scope_description="Isolated lab test environment",
        interface_name="mock-wlan0",
        mode="mock",
        confirmed_passive_only=True,
    )

    result = container.scanner_service.run_passive_scan(session.id, "mock-wlan0")
    assert len(result.access_points) >= 8
    assert len(result.devices) >= 5
    assert len(result.alerts) >= 1
    assert result.assessment.total_findings >= 3

    # Verify Dashboard KPIs
    metrics = container.audit_service.get_dashboard_metrics(session.id)
    assert metrics.unique_access_points == len(result.access_points)
    assert metrics.open_networks >= 2
    assert metrics.wpa3_networks >= 1
    assert metrics.suspicious_aps >= 1

    # Verify Device & Traffic analytics + CSV
    dev_rows = container.device_traffic_service.list_devices_with_network(session.id)
    assert len(dev_rows) == len(result.devices)
    traffic = container.device_traffic_service.get_traffic_analytics(session.id)
    assert traffic.total_packets > 0
    traffic_csv = container.device_traffic_service.export_traffic_report_csv(
        session.id, tmp_path / "traffic.csv"
    )
    assert traffic_csv.is_file()

    # Verify Scanner CSV Export
    scan_csv = container.scanner_service.export_access_points_csv(
        session.id, tmp_path / "scan.csv"
    )
    assert scan_csv.is_file() and scan_csv.stat().st_size > 100

    # Verify PDF, Excel, and CSV Audit Reports
    pdf_path = tmp_path / "audit_report.pdf"
    pdf_rec = container.report_service.generate_pdf(session.id, pdf_path)
    assert pdf_rec.report_format == "PDF"
    assert pdf_path.is_file() and pdf_path.read_bytes().startswith(b"%PDF")

    xlsx_path = tmp_path / "audit_report.xlsx"
    xlsx_rec = container.report_service.generate_excel(session.id, xlsx_path)
    assert xlsx_rec.report_format == "EXCEL"
    wb = openpyxl.load_workbook(xlsx_path)
    assert set(wb.sheetnames) == {
        "Audit Summary",
        "Wireless Inventory",
        "Security Findings",
        "Security Alerts",
    }

    csv_path = tmp_path / "audit_report.csv"
    csv_rec = container.report_service.generate_csv(session.id, csv_path)
    assert csv_rec.report_format == "CSV"
    assert "M WiFi Security Lab" in csv_path.read_text(encoding="utf-8")
