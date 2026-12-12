"""Mandatory authorization confirmation gate for wireless security audits."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from models.base import utc_now


class AuthorizationError(PermissionError):
    """Raised when an audit action is attempted without explicit authorization."""


@dataclass
class AuthorizationRecord:
    """Validated authorization record for an audit session."""

    auditor_name: str
    organization: str
    authorization_reference: str
    scope_description: str
    confirmed_passive_only: bool
    confirmed_at: datetime


class AuthorizationGuard:
    """Enforces explicit authorization before wireless auditing begins."""

    @staticmethod
    def validate(
        auditor_name: str,
        organization: str,
        authorization_reference: str,
        scope_description: str,
        confirmed_passive_only: bool,
    ) -> AuthorizationRecord:
        if not confirmed_passive_only:
            raise AuthorizationError(
                "Explicit confirmation of authorized, non-disruptive passive auditing is required."
            )
        if not auditor_name or not auditor_name.strip():
            raise AuthorizationError("Auditor name is required.")
        if not authorization_reference or len(authorization_reference.strip()) < 3:
            raise AuthorizationError(
                "A valid authorization reference (e.g., ticket or written approval ID) is required."
            )
        if not scope_description or len(scope_description.strip()) < 5:
            raise AuthorizationError("Authorized audit scope description is required.")

        return AuthorizationRecord(
            auditor_name=auditor_name.strip(),
            organization=(organization or "M Designs").strip(),
            authorization_reference=authorization_reference.strip(),
            scope_description=scope_description.strip(),
            confirmed_passive_only=True,
            confirmed_at=utc_now(),
        )
