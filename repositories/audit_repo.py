"""Repositories for users, audit sessions, activity logs, and settings."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from sqlalchemy import desc

from database.engine import DatabaseManager
from models.base import utc_now
from models.entities import ActivityLog, ApplicationSetting, AuditSession, User


class UserRepository:
    """CRUD operations for auditor profiles."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def get_default_user(self) -> User:
        with self._db.session_scope() as session:
            user = session.query(User).filter_by(username="auditor").first()
            if user is None:
                user = User(
                    username="auditor",
                    full_name="M Designs Security Auditor",
                    email="audit@mdesigns.local",
                    role="lead_auditor",
                    organization="M Designs",
                )
                session.add(user)
                session.flush()
            session.expunge(user)
            return user

    def get_by_id(self, user_id: int) -> Optional[User]:
        with self._db.session_scope() as session:
            user = session.get(User, user_id)
            if user:
                session.expunge(user)
            return user


class AuditSessionRepository:
    """Persistence for authorized audit sessions."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def create(
        self,
        title: str,
        authorization_reference: str,
        scope_description: str,
        interface_name: str,
        mode: str,
        user_id: Optional[int] = None,
        authorization_confirmed: bool = True,
    ) -> AuditSession:
        now = utc_now()
        with self._db.session_scope() as session:
            audit_session = AuditSession(
                user_id=user_id,
                title=title.strip() or "Wireless Security Audit",
                scope_description=scope_description.strip(),
                authorization_reference=authorization_reference.strip(),
                authorization_confirmed=authorization_confirmed,
                authorized_at=now if authorization_confirmed else None,
                interface_name=interface_name,
                mode=mode,
                status="active",
                started_at=now,
            )
            session.add(audit_session)
            session.flush()
            session.expunge(audit_session)
            return audit_session

    def get_by_id(self, session_id: int) -> Optional[AuditSession]:
        with self._db.session_scope() as session:
            obj = session.get(AuditSession, session_id)
            if obj:
                session.expunge(obj)
            return obj

    def list_recent(self, limit: int = 20) -> List[AuditSession]:
        with self._db.session_scope() as session:
            items = (
                session.query(AuditSession)
                .order_by(desc(AuditSession.started_at))
                .limit(limit)
                .all()
            )
            for item in items:
                session.expunge(item)
            return items

    def close_session(self, session_id: int) -> Optional[AuditSession]:
        with self._db.session_scope() as session:
            obj = session.get(AuditSession, session_id)
            if obj is None:
                return None
            obj.status = "completed"
            obj.ended_at = utc_now()
            session.flush()
            session.expunge(obj)
            return obj


class SettingsRepository:
    """Typed access to application_settings."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def get(self, key: str, default: Any = None) -> Any:
        with self._db.session_scope() as session:
            row = session.query(ApplicationSetting).filter_by(setting_key=key).first()
            if row is None:
                return default
            return self._cast(row.setting_value, row.value_type)

    def set(
        self,
        key: str,
        value: Any,
        value_type: Optional[str] = None,
        category: str = "general",
        description: str = "",
    ) -> ApplicationSetting:
        inferred_type = value_type or self._infer_type(value)
        str_value = self._serialize(value, inferred_type)
        with self._db.session_scope() as session:
            row = session.query(ApplicationSetting).filter_by(setting_key=key).first()
            if row is None:
                row = ApplicationSetting(
                    setting_key=key,
                    setting_value=str_value,
                    value_type=inferred_type,
                    category=category,
                    description=description,
                )
                session.add(row)
            else:
                row.setting_value = str_value
                row.value_type = inferred_type
                if description:
                    row.description = description
            session.flush()
            session.expunge(row)
            return row

    def get_all(self) -> Dict[str, Any]:
        with self._db.session_scope() as session:
            rows = session.query(ApplicationSetting).all()
            return {r.setting_key: self._cast(r.setting_value, r.value_type) for r in rows}

    @staticmethod
    def _infer_type(value: Any) -> str:
        if isinstance(value, bool):
            return "bool"
        if isinstance(value, int):
            return "int"
        if isinstance(value, float):
            return "float"
        return "str"

    @staticmethod
    def _serialize(value: Any, value_type: str) -> str:
        if value_type == "bool":
            return "true" if bool(value) else "false"
        return str(value)

    @staticmethod
    def _cast(raw: str, value_type: str) -> Any:
        if value_type == "bool":
            return raw.strip().lower() in ("true", "1", "yes", "on")
        if value_type == "int":
            try:
                return int(raw)
            except ValueError:
                return 0
        if value_type == "float":
            try:
                return float(raw)
            except ValueError:
                return 0.0
        return raw


class ActivityLogRepository:
    """Append-only audit trail for application actions."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def log(
        self,
        action: str,
        module: str,
        message: str,
        level: str = "INFO",
        user_id: Optional[int] = None,
        audit_session_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ActivityLog:
        with self._db.session_scope() as session:
            entry = ActivityLog(
                user_id=user_id,
                audit_session_id=audit_session_id,
                action=action,
                module=module,
                level=level.upper(),
                message=message,
                metadata_json=json.dumps(metadata or {}),
            )
            session.add(entry)
            session.flush()
            session.expunge(entry)
            return entry

    def list_recent(self, limit: int = 50) -> List[ActivityLog]:
        with self._db.session_scope() as session:
            rows = (
                session.query(ActivityLog)
                .order_by(desc(ActivityLog.created_at))
                .limit(limit)
                .all()
            )
            for row in rows:
                session.expunge(row)
            return rows
