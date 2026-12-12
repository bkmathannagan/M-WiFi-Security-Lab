"""Repositories for security findings, alerts, and generated reports."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import desc

from database.engine import DatabaseManager
from models.base import utc_now
from models.entities import Report, SecurityAlert, SecurityFinding


class SecurityFindingRepository:
    """Persistence for passive security assessment findings."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def replace_for_session(
        self, audit_session_id: int, findings: List[SecurityFinding]
    ) -> List[SecurityFinding]:
        with self._db.session_scope() as session:
            session.query(SecurityFinding).filter_by(audit_session_id=audit_session_id).delete()
            for item in findings:
                session.add(item)
            session.flush()
            for item in findings:
                session.expunge(item)
            return findings

    def list_by_session(self, audit_session_id: int) -> List[SecurityFinding]:
        with self._db.session_scope() as session:
            rows = (
                session.query(SecurityFinding)
                .filter_by(audit_session_id=audit_session_id)
                .order_by(desc(SecurityFinding.risk_score))
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows


class SecurityAlertRepository:
    """Persistence for defensive rogue AP and anomaly alerts."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def create(
        self,
        audit_session_id: int,
        alert_type: str,
        severity: str,
        title: str,
        details: str,
        access_point_id: Optional[int] = None,
    ) -> SecurityAlert:
        with self._db.session_scope() as session:
            existing = (
                session.query(SecurityAlert)
                .filter_by(
                    audit_session_id=audit_session_id,
                    access_point_id=access_point_id,
                    alert_type=alert_type,
                    title=title,
                    status="open",
                )
                .first()
            )
            if existing is not None:
                existing.details = details
                existing.detected_at = utc_now()
                session.flush()
                session.expunge(existing)
                return existing

            alert = SecurityAlert(
                audit_session_id=audit_session_id,
                access_point_id=access_point_id,
                alert_type=alert_type,
                severity=severity,
                title=title,
                details=details,
                status="open",
                detected_at=utc_now(),
            )
            session.add(alert)
            session.flush()
            session.expunge(alert)
            return alert

    def list_by_session(self, audit_session_id: int) -> List[SecurityAlert]:
        with self._db.session_scope() as session:
            rows = (
                session.query(SecurityAlert)
                .filter_by(audit_session_id=audit_session_id)
                .order_by(desc(SecurityAlert.detected_at))
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows

    def acknowledge(self, alert_id: int) -> bool:
        with self._db.session_scope() as session:
            alert = session.get(SecurityAlert, alert_id)
            if alert is None:
                return False
            alert.status = "acknowledged"
            alert.acknowledged_at = utc_now()
            return True


class ReportRepository:
    """Persistence for exported audit report records."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def create(
        self,
        audit_session_id: int,
        title: str,
        report_format: str,
        file_path: str,
        findings_count: int,
        overall_risk_score: float,
        generated_by_user_id: Optional[int] = None,
    ) -> Report:
        with self._db.session_scope() as session:
            rep = Report(
                audit_session_id=audit_session_id,
                generated_by_user_id=generated_by_user_id,
                title=title,
                report_format=report_format.upper(),
                file_path=file_path,
                findings_count=findings_count,
                overall_risk_score=overall_risk_score,
                generated_at=utc_now(),
            )
            session.add(rep)
            session.flush()
            session.expunge(rep)
            return rep

    def list_all(self, limit: int = 50) -> List[Report]:
        with self._db.session_scope() as session:
            rows = (
                session.query(Report)
                .order_by(desc(Report.generated_at))
                .limit(limit)
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows
