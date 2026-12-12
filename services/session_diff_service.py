"""Audit Session Comparison & Baseline Drift Diff Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from models.entities import AccessPoint
from repositories import (
    AccessPointRepository,
    SecurityAlertRepository,
    SecurityFindingRepository,
)
from security.rogue_detector import SECURITY_RANK
from utils.validators import normalize_bssid


@dataclass
class SecurityDriftItem:
    """Represents a security protocol change on an existing BSSID between two sessions."""

    bssid: str
    ssid: str
    baseline_protocol: str
    target_protocol: str
    change_type: str  # "Downgrade", "Upgrade", or "Changed"


@dataclass
class SessionDiffResult:
    """Structured baseline drift diff between two audit sessions."""

    baseline_session_id: int
    target_session_id: int
    new_aps: List[AccessPoint] = field(default_factory=list)
    removed_aps: List[AccessPoint] = field(default_factory=list)
    security_changes: List[SecurityDriftItem] = field(default_factory=list)
    baseline_risk_score: float = 0.0
    target_risk_score: float = 0.0
    risk_score_delta: float = 0.0
    baseline_alert_count: int = 0
    target_alert_count: int = 0


class SessionDiffService:
    """Compares two persisted audit sessions to identify wireless infrastructure drift."""

    def __init__(
        self,
        ap_repo: AccessPointRepository,
        finding_repo: SecurityFindingRepository,
        alert_repo: SecurityAlertRepository,
    ) -> None:
        self._ap_repo = ap_repo
        self._finding_repo = finding_repo
        self._alert_repo = alert_repo

    def compare(self, baseline_session_id: int, target_session_id: int) -> SessionDiffResult:
        base_aps = self._ap_repo.list_by_session(baseline_session_id)
        targ_aps = self._ap_repo.list_by_session(target_session_id)

        base_map: Dict[str, AccessPoint] = {normalize_bssid(a.bssid): a for a in base_aps}
        targ_map: Dict[str, AccessPoint] = {normalize_bssid(a.bssid): a for a in targ_aps}

        new_aps = [ap for bssid, ap in targ_map.items() if bssid not in base_map]
        removed_aps = [ap for bssid, ap in base_map.items() if bssid not in targ_map]

        sec_changes: List[SecurityDriftItem] = []
        for bssid, targ_ap in targ_map.items():
            if bssid not in base_map:
                continue
            base_ap = base_map[bssid]
            if base_ap.security_protocol != targ_ap.security_protocol:
                base_rank = SECURITY_RANK.get(base_ap.security_protocol, 0)
                targ_rank = SECURITY_RANK.get(targ_ap.security_protocol, 0)
                if targ_rank < base_rank:
                    ctype = "Downgrade"
                elif targ_rank > base_rank:
                    ctype = "Upgrade"
                else:
                    ctype = "Changed"
                sec_changes.append(
                    SecurityDriftItem(
                        bssid=bssid,
                        ssid=targ_ap.ssid,
                        baseline_protocol=base_ap.security_protocol,
                        target_protocol=targ_ap.security_protocol,
                        change_type=ctype,
                    )
                )

        base_risk = self._session_risk(baseline_session_id)
        targ_risk = self._session_risk(target_session_id)
        base_alerts = len(self._alert_repo.list_by_session(baseline_session_id))
        targ_alerts = len(self._alert_repo.list_by_session(target_session_id))

        return SessionDiffResult(
            baseline_session_id=baseline_session_id,
            target_session_id=target_session_id,
            new_aps=new_aps,
            removed_aps=removed_aps,
            security_changes=sec_changes,
            baseline_risk_score=base_risk,
            target_risk_score=targ_risk,
            risk_score_delta=round(targ_risk - base_risk, 1),
            baseline_alert_count=base_alerts,
            target_alert_count=targ_alerts,
        )

    def _session_risk(self, session_id: int) -> float:
        findings = self._finding_repo.list_by_session(session_id)
        non_info = [f.risk_score for f in findings if f.severity != "Info"]
        if not non_info:
            return 5.0 if findings else 0.0
        return round(
            min(100.0, (sum(non_info) / len(non_info)) * 0.6 + max(non_info) * 0.4), 1
        )
