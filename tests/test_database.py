"""Automated tests for SQLite database schema, migrations, and repository CRUD."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import inspect

from database.engine import DatabaseManager
from database.migrations import CURRENT_SCHEMA_VERSION, run_migrations
from models.base import utc_now
from models.entities import SecurityFinding
from repositories import (
    AccessPointRepository,
    ActivityLogRepository,
    ApprovedAccessPointRepository,
    AuditSessionRepository,
    NetworkObservationRepository,
    ReportRepository,
    SecurityAlertRepository,
    SecurityFindingRepository,
    SettingsRepository,
    UserRepository,
    WirelessDeviceRepository,
    WirelessNetworkRepository,
)


@pytest.fixture()
def db_manager():
    db = DatabaseManager(":memory:")
    version = run_migrations(db)
    assert version == CURRENT_SCHEMA_VERSION
    yield db
    db.dispose()


def test_all_12_tables_created(db_manager):
    inspector = inspect(db_manager.engine)
    tables = set(inspector.get_table_names())
    expected = {
        "users",
        "audit_sessions",
        "wireless_networks",
        "access_points",
        "approved_access_points",
        "wireless_devices",
        "security_findings",
        "security_alerts",
        "network_observations",
        "reports",
        "application_settings",
        "activity_logs",
        "schema_migrations",
    }
    assert expected.issubset(tables)


def test_migrations_are_idempotent(db_manager):
    version_again = run_migrations(db_manager)
    assert version_again == CURRENT_SCHEMA_VERSION


def test_full_relational_crud_flow(db_manager):
    user_repo = UserRepository(db_manager)
    session_repo = AuditSessionRepository(db_manager)
    net_repo = WirelessNetworkRepository(db_manager)
    ap_repo = AccessPointRepository(db_manager)
    approved_repo = ApprovedAccessPointRepository(db_manager)
    dev_repo = WirelessDeviceRepository(db_manager)
    obs_repo = NetworkObservationRepository(db_manager)
    finding_repo = SecurityFindingRepository(db_manager)
    alert_repo = SecurityAlertRepository(db_manager)
    report_repo = ReportRepository(db_manager)
    log_repo = ActivityLogRepository(db_manager)

    user = user_repo.get_default_user()
    audit_session = session_repo.create(
        title="Q4 Lab Audit",
        authorization_reference="AUTH-2026-001",
        scope_description="Authorized lab subnet",
        interface_name="mock-wlan0",
        mode="mock",
        user_id=user.id,
    )
    assert audit_session.authorization_confirmed is True

    net = net_repo.upsert(audit_session.id, "MDesigns-Corp", False, "WPA3", "AES-GCMP", "5 GHz")
    ap = ap_repo.upsert(
        audit_session_id=audit_session.id,
        network_id=net.id,
        bssid="00:1a:2b:10:20:01",
        ssid="MDesigns-Corp",
        vendor="Cisco Systems",
        channel=36,
        frequency_mhz=5180,
        signal_dbm=-45,
        signal_quality=100,
        encryption_type="AES-GCMP",
        security_protocol="WPA3",
        wps_observable=False,
    )
    assert ap.bssid == "00:1A:2B:10:20:01"

    approved = approved_repo.add_or_update("MDesigns-Corp", "00:1a:2b:10:20:01", "WPA3", 36, "Cisco Systems")
    assert len(approved_repo.list_active()) == 1
    assert approved.bssid == "00:1A:2B:10:20:01"

    dev = dev_repo.upsert(audit_session.id, "DEV-1111-2222-3333", "Apple, Inc.", -52, ap.id, "Laptop", retention_days=7)
    assert len(dev_repo.list_by_session(audit_session.id)) == 1

    obs = obs_repo.add(audit_session.id, 36, -45, ap.id, dev.id, packet_count=120, byte_count=64000)
    assert obs.packet_count == 120

    finding_repo.replace_for_session(
        audit_session.id,
        [
            SecurityFinding(
                audit_session_id=audit_session.id,
                access_point_id=ap.id,
                finding_code="INFO-WPA3",
                title="WPA3 Enabled",
                category="Encryption",
                severity="Info",
                risk_score=5.0,
                evidence_type="Passive Observation",
                explanation="Observed WPA3-SAE capability.",
                recommendation="Maintain current configuration.",
            )
        ],
    )
    assert len(finding_repo.list_by_session(audit_session.id)) == 1

    alert = alert_repo.create(
        audit_session.id, "unexpected_bssid", "High", "Unexpected BSSID", "Test details", ap.id
    )
    assert alert_repo.acknowledge(alert.id) is True

    rep = report_repo.create(audit_session.id, "Test PDF", "pdf", "/tmp/test.pdf", 1, 15.0, user.id)
    assert rep.report_format == "PDF"

    log_entry = log_repo.log("TEST_EVENT", "tests", "Verified CRUD", user_id=user.id, audit_session_id=audit_session.id)
    assert log_entry.module == "tests"

    # Test privacy retention purge
    purged = dev_repo.purge_expired(reference_time=utc_now() + timedelta(days=30))
    assert purged == 1
    assert len(dev_repo.list_by_session(audit_session.id)) == 0


def test_application_settings_typed_roundtrip(db_manager):
    settings_repo = SettingsRepository(db_manager)
    assert settings_repo.get("theme") == "dark"
    assert settings_repo.get("scan_interval_seconds") == 10
    assert settings_repo.get("pseudonymize_devices") is True

    settings_repo.set("theme", "light")
    settings_repo.set("device_retention_days", 30)
    settings_repo.set("pseudonymize_devices", False)
    settings_repo.set("custom_threshold", 0.75)

    assert settings_repo.get("theme") == "light"
    assert settings_repo.get("device_retention_days") == 30
    assert settings_repo.get("pseudonymize_devices") is False
    assert settings_repo.get("custom_threshold") == pytest.approx(0.75)
