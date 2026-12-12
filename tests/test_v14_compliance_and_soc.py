"""Automated tests for v1.4: Compliance Framework Mapper & Defensive SOC (CEF/JSON/Webhook)."""

from __future__ import annotations

import json
from pathlib import Path

from application.container import ServiceContainer
from models.entities import SecurityAlert, SecurityFinding
from security.compliance_mapper import ComplianceMapper
from services.soc_alert_service import SOCAlertService


def test_compliance_mapper_maps_known_findings_and_summarizes():
    f_open = SecurityFinding(
        audit_session_id=1,
        finding_code="WLAN-OPEN-001",
        title="Open Network",
        category="Open Network Exposure",
        severity="Critical",
        risk_score=90.0,
        evidence_type="Passive Observation",
        explanation="Passive observation",
        recommendation="Enable WPA3",
    )
    f_rogue = SecurityFinding(
        audit_session_id=1,
        finding_code="WLAN-ROGUE-007",
        title="Rogue AP",
        category="Access Point Risk",
        severity="High",
        risk_score=85.0,
        evidence_type="Passive Observation",
        explanation="Passive observation",
        recommendation="Verify physically",
    )
    f_cong = SecurityFinding(
        audit_session_id=1,
        finding_code="WLAN-CONGESTION-CH6",
        title="Channel Congestion",
        category="Channel Congestion",
        severity="Low",
        risk_score=30.0,
        evidence_type="Passive Observation",
        explanation="Passive observation",
        recommendation="Move channels",
    )

    m_open = ComplianceMapper.map_finding(f_open)
    assert "4.2.1" in m_open.pci_dss_v4
    assert "12.6" in m_open.cis_v8

    m_rogue = ComplianceMapper.map_finding(f_rogue)
    assert "11.2.1" in m_rogue.pci_dss_v4
    assert "13.6" in m_rogue.cis_v8

    m_cong = ComplianceMapper.map_finding(f_cong)
    assert "3.2" in m_cong.nist_800_153

    summary = ComplianceMapper.summarize_controls([f_open, f_rogue, f_cong])
    assert len(summary["NIST SP 800-153"]) == 3
    assert len(summary["CIS Controls v8"]) == 3


def test_soc_siem_cef_json_export_and_webhook_validation(tmp_path: Path):
    container = ServiceContainer(db_path=":memory:", provider_mode="mock")
    try:
        container.audit_service.seed_sample_approved_aps_if_empty()
        session = container.audit_service.start_authorized_session(
            title="SOC Integration Audit",
            auditor_name="SOC Lead",
            organization="M Designs",
            authorization_reference="AUTH-SOC-14",
            scope_description="Blue team SIEM verification",
            interface_name="mock-wlan0",
            mode="mock",
            confirmed_passive_only=True,
        )
        container.scanner_service.run_passive_scan(session.id, "mock-wlan0")

        cef_path = container.soc_alert_service.export_alerts_cef(session.id, tmp_path / "alerts.cef")
        cef_text = cef_path.read_text(encoding="utf-8")
        assert cef_text.startswith("CEF:0|M Designs|M WiFi Security Lab|1.4|")

        json_path = container.soc_alert_service.export_alerts_json(session.id, tmp_path / "alerts.json")
        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        assert parsed["source"] == "M WiFi Security Lab"
        assert parsed["alert_count"] >= 1
        assert parsed["alerts"][0]["cef"].startswith("CEF:0|")

        # Verify webhook URL validation & payload structure
        assert SOCAlertService.validate_webhook_url("https://hooks.example.com/soc") is True
        assert SOCAlertService.validate_webhook_url("file:///etc/passwd") is False
        assert SOCAlertService.validate_webhook_url("") is False

        sample_alert = SecurityAlert(
            id=1,
            audit_session_id=session.id,
            alert_type="unexpected_bssid",
            severity="Critical",
            title="Unexpected BSSID on MDesigns-Corp",
            details="Passive observation test",
            status="open",
        )
        payload = container.soc_alert_service.build_webhook_payload(sample_alert)
        assert payload["severity"] == "Critical"
        assert "M WiFi Security Lab" in payload["text"]

        ok, msg = container.soc_alert_service.send_webhook_alert("ftp://invalid.local", sample_alert)
        assert ok is False
        assert "Invalid webhook URL" in msg

        # Verify HTML report includes NIST / CIS / PCI-DSS compliance text
        html_path = tmp_path / "compliance_report.html"
        container.report_service.generate_html(session.id, html_path)
        html_text = html_path.read_text(encoding="utf-8")
        assert "Compliance:" in html_text
        assert "PCI-DSS:" in html_text
    finally:
        container.shutdown()
