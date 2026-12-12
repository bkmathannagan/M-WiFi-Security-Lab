"""Versioned SQLite schema migration runner and default seed data."""

from __future__ import annotations

from typing import Dict, Tuple

from sqlalchemy import text

from database.engine import DatabaseManager
from models.entities import ApplicationSetting, User
from utils.logging_config import get_logger

logger = get_logger("database.migrations")

CURRENT_SCHEMA_VERSION = 1

DEFAULT_SETTINGS: Dict[str, Tuple[str, str, str, str]] = {
    "theme": ("dark", "str", "appearance", "Desktop UI color theme (dark or light)"),
    "scan_provider": ("auto", "str", "wireless", "Wireless provider mode (auto, nmcli, iw, mock)"),
    "scan_interval_seconds": ("10", "int", "wireless", "Passive scan refresh interval in seconds"),
    "device_retention_days": ("14", "int", "privacy", "Days to retain observed wireless device records"),
    "pseudonymize_devices": ("true", "bool", "privacy", "Pseudonymize observed client MAC addresses"),
    "rssi_anomaly_threshold_dbm": ("25", "int", "security", "Signal delta threshold for rogue AP anomaly alert"),
    "portal_lab_port": ("8765", "int", "awareness", "Localhost-only port for Captive Portal Awareness Lab"),
    "default_auditor_name": ("M Designs Security Auditor", "str", "audit", "Default auditor name for reports"),
    "default_organization": ("M Designs", "str", "audit", "Organization name shown in audit reports"),
    "soc_webhook_enabled": ("false", "bool", "soc", "Send outbound webhook on Critical Rogue AP alerts"),
    "soc_webhook_url": ("", "str", "soc", "Optional HTTPS/HTTP webhook URL for SOC notifications"),
}


def _ensure_migrations_table(db: DatabaseManager) -> None:
    with db.engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    description TEXT NOT NULL,
                    applied_at TEXT DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
                """
            )
        )


def _get_applied_version(db: DatabaseManager) -> int:
    with db.engine.begin() as conn:
        result = conn.execute(text("SELECT COALESCE(MAX(version), 0) FROM schema_migrations"))
        return int(result.scalar_one())


def _seed_defaults(db: DatabaseManager) -> None:
    with db.session_scope() as session:
        existing_user = session.query(User).filter_by(username="auditor").first()
        if existing_user is None:
            session.add(
                User(
                    username="auditor",
                    full_name="M Designs Security Auditor",
                    email="audit@mdesigns.local",
                    role="lead_auditor",
                    organization="M Designs",
                    is_active=True,
                )
            )

        for key, (value, vtype, category, desc) in DEFAULT_SETTINGS.items():
            existing = session.query(ApplicationSetting).filter_by(setting_key=key).first()
            if existing is None:
                session.add(
                    ApplicationSetting(
                        setting_key=key,
                        setting_value=value,
                        value_type=vtype,
                        category=category,
                        description=desc,
                    )
                )


def run_migrations(db: DatabaseManager) -> int:
    """Run all pending schema migrations idempotently and return current version."""
    _ensure_migrations_table(db)
    current = _get_applied_version(db)

    if current < 1:
        logger.info("Applying schema migration v1: initial normalized 12-table schema")
        db.create_all_tables()
        with db.engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, description) "
                    "VALUES (:v, :d)"
                ),
                {"v": 1, "d": "Initial normalized 12-table schema for M WiFi Security Lab"},
            )
        current = 1

    _seed_defaults(db)
    return current
