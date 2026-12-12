"""Normalized SQLAlchemy 2.0 ORM models for all 12 SQLite tables."""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin, utc_now


class User(TimestampMixin, Base):
    """Auditor / operator profile."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    role: Mapped[str] = mapped_column(String(32), default="auditor", nullable=False)
    organization: Mapped[str] = mapped_column(String(128), default="M Designs", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    audit_sessions: Mapped[List["AuditSession"]] = relationship(back_populates="user")
    reports: Mapped[List["Report"]] = relationship(back_populates="generated_by")
    activity_logs: Mapped[List["ActivityLog"]] = relationship(back_populates="user")


class AuditSession(TimestampMixin, Base):
    """Authorized wireless auditing or monitoring session."""

    __tablename__ = "audit_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    scope_description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    authorization_reference: Mapped[str] = mapped_column(String(128), nullable=False)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorized_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    interface_name: Mapped[str] = mapped_column(String(64), default="mock0", nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="mock", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[Optional["User"]] = relationship(back_populates="audit_sessions")
    networks: Mapped[List["WirelessNetwork"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    access_points: Mapped[List["AccessPoint"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    devices: Mapped[List["WirelessDevice"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    observations: Mapped[List["NetworkObservation"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    findings: Mapped[List["SecurityFinding"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    alerts: Mapped[List["SecurityAlert"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    reports: Mapped[List["Report"]] = relationship(
        back_populates="audit_session", cascade="all, delete-orphan"
    )
    activity_logs: Mapped[List["ActivityLog"]] = relationship(back_populates="audit_session")


class WirelessNetwork(TimestampMixin, Base):
    """Logical wireless network (SSID) discovered during an audit session."""

    __tablename__ = "wireless_networks"
    __table_args__ = (
        UniqueConstraint("audit_session_id", "ssid", name="uq_network_session_ssid"),
        Index("idx_network_ssid", "ssid"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ssid: Mapped[str] = mapped_column(String(128), nullable=False)
    is_hidden: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    primary_security_protocol: Mapped[str] = mapped_column(
        String(64), default="Unknown", nullable=False
    )
    primary_encryption: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    band: Mapped[str] = mapped_column(String(16), default="2.4 GHz", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    audit_session: Mapped["AuditSession"] = relationship(back_populates="networks")
    access_points: Mapped[List["AccessPoint"]] = relationship(
        back_populates="network", cascade="all, delete-orphan"
    )


class AccessPoint(TimestampMixin, Base):
    """Physical/virtual BSSID observed passively."""

    __tablename__ = "access_points"
    __table_args__ = (
        UniqueConstraint("audit_session_id", "bssid", name="uq_ap_session_bssid"),
        Index("idx_ap_ssid", "ssid"),
        Index("idx_ap_bssid", "bssid"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    network_id: Mapped[int] = mapped_column(
        ForeignKey("wireless_networks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    bssid: Mapped[str] = mapped_column(String(32), nullable=False)
    ssid: Mapped[str] = mapped_column(String(128), nullable=False)
    vendor: Mapped[str] = mapped_column(String(128), default="Unknown", nullable=False)
    channel: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    frequency_mhz: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    signal_dbm: Mapped[int] = mapped_column(Integer, default=-100, nullable=False)
    signal_quality: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    encryption_type: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    security_protocol: Mapped[str] = mapped_column(String(64), default="Unknown", nullable=False)
    wps_observable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_rogue_flagged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    network: Mapped["WirelessNetwork"] = relationship(back_populates="access_points")
    audit_session: Mapped["AuditSession"] = relationship(back_populates="access_points")
    devices: Mapped[List["WirelessDevice"]] = relationship(back_populates="associated_ap")
    observations: Mapped[List["NetworkObservation"]] = relationship(
        back_populates="access_point", cascade="all, delete-orphan"
    )
    findings: Mapped[List["SecurityFinding"]] = relationship(
        back_populates="access_point", cascade="all, delete-orphan"
    )
    alerts: Mapped[List["SecurityAlert"]] = relationship(
        back_populates="access_point", cascade="all, delete-orphan"
    )


class ApprovedAccessPoint(TimestampMixin, Base):
    """Administrator-maintained baseline inventory of authorized APs."""

    __tablename__ = "approved_access_points"
    __table_args__ = (Index("idx_approved_ap_ssid", "ssid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ssid: Mapped[str] = mapped_column(String(128), nullable=False)
    bssid: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    expected_security: Mapped[str] = mapped_column(String(64), default="WPA2", nullable=False)
    expected_channel: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    expected_vendor: Mapped[str] = mapped_column(String(128), default="Unknown", nullable=False)
    location_label: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class WirelessDevice(TimestampMixin, Base):
    """Passively observed wireless client device with retention policy support."""

    __tablename__ = "wireless_devices"
    __table_args__ = (
        UniqueConstraint("audit_session_id", "device_identifier", name="uq_device_session_id"),
        Index("idx_devices_retention", "retention_expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    associated_ap_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("access_points.id", ondelete="SET NULL"), nullable=True, index=True
    )
    device_identifier: Mapped[str] = mapped_column(String(64), nullable=False)
    vendor: Mapped[str] = mapped_column(String(128), default="Unknown", nullable=False)
    signal_dbm: Mapped[int] = mapped_column(Integer, default=-100, nullable=False)
    device_type: Mapped[str] = mapped_column(String(64), default="Station", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    retention_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    audit_session: Mapped["AuditSession"] = relationship(back_populates="devices")
    associated_ap: Mapped[Optional["AccessPoint"]] = relationship(back_populates="devices")
    observations: Mapped[List["NetworkObservation"]] = relationship(back_populates="device")


class NetworkObservation(TimestampMixin, Base):
    """Time-series passive RF and aggregate traffic metrics."""

    __tablename__ = "network_observations"
    __table_args__ = (Index("idx_obs_session_time", "audit_session_id", "observed_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    access_point_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=True, index=True
    )
    device_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("wireless_devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    channel: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    signal_dbm: Mapped[int] = mapped_column(Integer, default=-100, nullable=False)
    packet_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    byte_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    audit_session: Mapped["AuditSession"] = relationship(back_populates="observations")
    access_point: Mapped[Optional["AccessPoint"]] = relationship(back_populates="observations")
    device: Mapped[Optional["WirelessDevice"]] = relationship(back_populates="observations")


class SecurityFinding(TimestampMixin, Base):
    """Passive wireless security assessment finding."""

    __tablename__ = "security_findings"
    __table_args__ = (Index("idx_findings_session_severity", "audit_session_id", "severity"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    access_point_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=True, index=True
    )
    finding_code: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    evidence_type: Mapped[str] = mapped_column(
        String(64), default="Passive Observation", nullable=False
    )
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    audit_session: Mapped["AuditSession"] = relationship(back_populates="findings")
    access_point: Mapped[Optional["AccessPoint"]] = relationship(back_populates="findings")


class SecurityAlert(TimestampMixin, Base):
    """Defensive rogue AP and wireless anomaly security alert."""

    __tablename__ = "security_alerts"
    __table_args__ = (
        Index("idx_alerts_status_severity", "status", "severity", "detected_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    access_point_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("access_points.id", ondelete="CASCADE"), nullable=True, index=True
    )
    alert_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    audit_session: Mapped["AuditSession"] = relationship(back_populates="alerts")
    access_point: Mapped[Optional["AccessPoint"]] = relationship(back_populates="alerts")


class Report(TimestampMixin, Base):
    """Generated audit report metadata."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_session_id: Mapped[int] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    generated_by_user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    overall_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    audit_session: Mapped["AuditSession"] = relationship(back_populates="reports")
    generated_by: Mapped[Optional["User"]] = relationship(back_populates="reports")


class ApplicationSetting(TimestampMixin, Base):
    """Persisted key-value application settings."""

    __tablename__ = "application_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    setting_key: Mapped[str] = mapped_column(String(96), unique=True, nullable=False, index=True)
    setting_value: Mapped[str] = mapped_column(Text, nullable=False)
    value_type: Mapped[str] = mapped_column(String(24), default="str", nullable=False)
    category: Mapped[str] = mapped_column(String(48), default="general", nullable=False)
    description: Mapped[str] = mapped_column(String(256), default="", nullable=False)


class ActivityLog(TimestampMixin, Base):
    """Immutable audit trail of application actions and events."""

    __tablename__ = "activity_logs"
    __table_args__ = (Index("idx_logs_created_module", "created_at", "module"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    audit_session_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("audit_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(96), nullable=False)
    module: Mapped[str] = mapped_column(String(64), nullable=False)
    level: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)

    user: Mapped[Optional["User"]] = relationship(back_populates="activity_logs")
    audit_session: Mapped[Optional["AuditSession"]] = relationship(back_populates="activity_logs")
