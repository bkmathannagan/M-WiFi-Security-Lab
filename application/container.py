"""Dependency Injection container wiring all layers of M WiFi Security Lab."""

from __future__ import annotations

from pathlib import Path
from typing import Union

from database.engine import DatabaseManager
from database.migrations import run_migrations
from reporting.report_service import ReportService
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
from security.risk_assessor import WirelessRiskAssessor
from services import (
    AuditService,
    AwarenessPortalLabService,
    DeviceTrafficService,
    ScannerService,
    SessionDiffService,
    SOCAlertService,
    SpectrumAnalysisService,
)
from utils.oui_lookup import OUILookup
from wireless.normalizer import WirelessDataNormalizer
from wireless.providers import create_provider


class ServiceContainer:
    """Central DI container separating UI from analysis, wireless, and database layers."""

    def __init__(
        self,
        db_path: Union[str, Path] = "data/mwifi_security_lab.db",
        provider_mode: str | None = None,
    ) -> None:
        self.db = DatabaseManager(db_path)
        run_migrations(self.db)

        # Repositories
        self.user_repo = UserRepository(self.db)
        self.session_repo = AuditSessionRepository(self.db)
        self.network_repo = WirelessNetworkRepository(self.db)
        self.ap_repo = AccessPointRepository(self.db)
        self.approved_ap_repo = ApprovedAccessPointRepository(self.db)
        self.device_repo = WirelessDeviceRepository(self.db)
        self.obs_repo = NetworkObservationRepository(self.db)
        self.finding_repo = SecurityFindingRepository(self.db)
        self.alert_repo = SecurityAlertRepository(self.db)
        self.report_repo = ReportRepository(self.db)
        self.settings_repo = SettingsRepository(self.db)
        self.log_repo = ActivityLogRepository(self.db)

        # Wireless layer
        custom_oui = str(self.settings_repo.get("custom_oui_file_path", "") or "").strip()
        extra_oui_path = Path(custom_oui) if custom_oui else None
        self.oui_lookup = OUILookup(extra_oui_file=extra_oui_path)
        self.normalizer = WirelessDataNormalizer(self.oui_lookup)
        effective_mode = provider_mode or str(self.settings_repo.get("scan_provider", "auto"))
        self.provider = create_provider(effective_mode, self.normalizer)

        # Domain & Application services
        self.risk_assessor = WirelessRiskAssessor()
        self.audit_service = AuditService(
            user_repo=self.user_repo,
            session_repo=self.session_repo,
            network_repo=self.network_repo,
            ap_repo=self.ap_repo,
            approved_ap_repo=self.approved_ap_repo,
            device_repo=self.device_repo,
            finding_repo=self.finding_repo,
            alert_repo=self.alert_repo,
            settings_repo=self.settings_repo,
            log_repo=self.log_repo,
        )
        self.scanner_service = ScannerService(
            provider=self.provider,
            session_repo=self.session_repo,
            network_repo=self.network_repo,
            ap_repo=self.ap_repo,
            approved_ap_repo=self.approved_ap_repo,
            device_repo=self.device_repo,
            obs_repo=self.obs_repo,
            finding_repo=self.finding_repo,
            alert_repo=self.alert_repo,
            settings_repo=self.settings_repo,
            log_repo=self.log_repo,
            risk_assessor=self.risk_assessor,
        )
        self.awareness_lab = AwarenessPortalLabService(log_repo=self.log_repo)
        self.device_traffic_service = DeviceTrafficService(
            device_repo=self.device_repo,
            ap_repo=self.ap_repo,
            obs_repo=self.obs_repo,
            settings_repo=self.settings_repo,
            log_repo=self.log_repo,
        )
        self.report_service = ReportService(
            user_repo=self.user_repo,
            session_repo=self.session_repo,
            ap_repo=self.ap_repo,
            finding_repo=self.finding_repo,
            alert_repo=self.alert_repo,
            report_repo=self.report_repo,
            settings_repo=self.settings_repo,
            log_repo=self.log_repo,
        )
        self.session_diff_service = SessionDiffService(
            ap_repo=self.ap_repo,
            finding_repo=self.finding_repo,
            alert_repo=self.alert_repo,
        )
        self.spectrum_service = SpectrumAnalysisService()
        self.soc_alert_service = SOCAlertService(
            alert_repo=self.alert_repo,
            log_repo=self.log_repo,
        )

    def switch_provider(self, mode: str) -> str:
        """Switch the active wireless provider mode and persist setting."""
        new_provider = create_provider(mode, self.normalizer)
        self.provider = new_provider
        self.scanner_service.set_provider(new_provider)
        self.settings_repo.set("scan_provider", mode, "str", "wireless")
        return new_provider.provider_name

    def import_oui_database(self, file_path: Path) -> int:
        """Import an official IEEE oui.csv or oui.txt file and persist its path."""
        loaded = self.oui_lookup.load_oui_file(file_path)
        self.settings_repo.set(
            "custom_oui_file_path",
            str(file_path),
            "str",
            "wireless",
            "Path to user-imported IEEE OUI database file",
        )
        self.log_repo.log(
            action="OUI_DATABASE_IMPORTED",
            module="settings",
            message=f"Imported {loaded} IEEE OUI entries from {file_path.name} (total: {self.oui_lookup.entry_count}).",
        )
        return loaded

    def shutdown(self) -> None:
        """Gracefully stop background services and close database connections."""
        self.awareness_lab.stop()
        self.db.dispose()
