"""Repositories for wireless networks, access points, approved APs, devices, and observations."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import desc

from database.engine import DatabaseManager
from models.base import utc_now
from models.entities import (
    AccessPoint,
    ApprovedAccessPoint,
    NetworkObservation,
    WirelessDevice,
    WirelessNetwork,
)
from utils.validators import normalize_bssid


class WirelessNetworkRepository:
    """Persistence for discovered SSIDs."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def upsert(
        self,
        audit_session_id: int,
        ssid: str,
        is_hidden: bool,
        security_protocol: str,
        encryption: str,
        band: str,
    ) -> WirelessNetwork:
        now = utc_now()
        display_ssid = ssid if ssid else "<Hidden SSID>"
        with self._db.session_scope() as session:
            existing = (
                session.query(WirelessNetwork)
                .filter_by(audit_session_id=audit_session_id, ssid=display_ssid)
                .first()
            )
            if existing is None:
                existing = WirelessNetwork(
                    audit_session_id=audit_session_id,
                    ssid=display_ssid,
                    is_hidden=is_hidden,
                    primary_security_protocol=security_protocol,
                    primary_encryption=encryption,
                    band=band,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                session.add(existing)
            else:
                existing.last_seen_at = now
                existing.primary_security_protocol = security_protocol
                existing.primary_encryption = encryption
                existing.band = band
            session.flush()
            session.expunge(existing)
            return existing

    def list_by_session(self, audit_session_id: int) -> List[WirelessNetwork]:
        with self._db.session_scope() as session:
            rows = (
                session.query(WirelessNetwork)
                .filter_by(audit_session_id=audit_session_id)
                .order_by(WirelessNetwork.ssid)
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows


class AccessPointRepository:
    """Persistence for observed BSSIDs."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def upsert(
        self,
        audit_session_id: int,
        network_id: int,
        bssid: str,
        ssid: str,
        vendor: str,
        channel: int,
        frequency_mhz: int,
        signal_dbm: int,
        signal_quality: int,
        encryption_type: str,
        security_protocol: str,
        wps_observable: bool = False,
    ) -> AccessPoint:
        now = utc_now()
        norm_bssid = normalize_bssid(bssid)
        display_ssid = ssid if ssid else "<Hidden SSID>"
        with self._db.session_scope() as session:
            ap = (
                session.query(AccessPoint)
                .filter_by(audit_session_id=audit_session_id, bssid=norm_bssid)
                .first()
            )
            if ap is None:
                ap = AccessPoint(
                    network_id=network_id,
                    audit_session_id=audit_session_id,
                    bssid=norm_bssid,
                    ssid=display_ssid,
                    vendor=vendor,
                    channel=channel,
                    frequency_mhz=frequency_mhz,
                    signal_dbm=signal_dbm,
                    signal_quality=signal_quality,
                    encryption_type=encryption_type,
                    security_protocol=security_protocol,
                    wps_observable=wps_observable,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                session.add(ap)
            else:
                ap.ssid = display_ssid
                ap.vendor = vendor
                ap.channel = channel
                ap.frequency_mhz = frequency_mhz
                ap.signal_dbm = signal_dbm
                ap.signal_quality = signal_quality
                ap.encryption_type = encryption_type
                ap.security_protocol = security_protocol
                ap.wps_observable = wps_observable
                ap.last_seen_at = now
            session.flush()
            session.expunge(ap)
            return ap

    def list_by_session(self, audit_session_id: int) -> List[AccessPoint]:
        with self._db.session_scope() as session:
            rows = (
                session.query(AccessPoint)
                .filter_by(audit_session_id=audit_session_id)
                .order_by(desc(AccessPoint.signal_dbm))
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows

    def mark_rogue(self, ap_id: int, is_rogue: bool = True) -> None:
        with self._db.session_scope() as session:
            ap = session.get(AccessPoint, ap_id)
            if ap is not None:
                ap.is_rogue_flagged = is_rogue


class ApprovedAccessPointRepository:
    """Administrator-maintained approved AP baseline inventory."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def add_or_update(
        self,
        ssid: str,
        bssid: str,
        expected_security: str = "WPA2",
        expected_channel: Optional[int] = None,
        expected_vendor: str = "Unknown",
        location_label: str = "",
        notes: str = "",
    ) -> ApprovedAccessPoint:
        norm_bssid = normalize_bssid(bssid)
        with self._db.session_scope() as session:
            row = session.query(ApprovedAccessPoint).filter_by(bssid=norm_bssid).first()
            if row is None:
                row = ApprovedAccessPoint(
                    ssid=ssid.strip(),
                    bssid=norm_bssid,
                    expected_security=expected_security,
                    expected_channel=expected_channel,
                    expected_vendor=expected_vendor,
                    location_label=location_label,
                    notes=notes,
                    is_active=True,
                )
                session.add(row)
            else:
                row.ssid = ssid.strip()
                row.expected_security = expected_security
                row.expected_channel = expected_channel
                row.expected_vendor = expected_vendor
                row.location_label = location_label
                row.notes = notes
                row.is_active = True
            session.flush()
            session.expunge(row)
            return row

    def list_active(self) -> List[ApprovedAccessPoint]:
        with self._db.session_scope() as session:
            rows = (
                session.query(ApprovedAccessPoint)
                .filter_by(is_active=True)
                .order_by(ApprovedAccessPoint.ssid)
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows

    def delete(self, approved_id: int) -> bool:
        with self._db.session_scope() as session:
            row = session.get(ApprovedAccessPoint, approved_id)
            if row is None:
                return False
            session.delete(row)
            return True


class WirelessDeviceRepository:
    """Persistence for passively observed wireless devices with retention policies."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def upsert(
        self,
        audit_session_id: int,
        device_identifier: str,
        vendor: str,
        signal_dbm: int,
        associated_ap_id: Optional[int] = None,
        device_type: str = "Station",
        retention_days: int = 14,
    ) -> WirelessDevice:
        now = utc_now()
        expires = now + timedelta(days=max(1, int(retention_days)))
        with self._db.session_scope() as session:
            dev = (
                session.query(WirelessDevice)
                .filter_by(
                    audit_session_id=audit_session_id,
                    device_identifier=device_identifier,
                )
                .first()
            )
            if dev is None:
                dev = WirelessDevice(
                    audit_session_id=audit_session_id,
                    associated_ap_id=associated_ap_id,
                    device_identifier=device_identifier,
                    vendor=vendor,
                    signal_dbm=signal_dbm,
                    device_type=device_type,
                    first_seen_at=now,
                    last_seen_at=now,
                    retention_expires_at=expires,
                )
                session.add(dev)
            else:
                dev.vendor = vendor
                dev.signal_dbm = signal_dbm
                dev.associated_ap_id = associated_ap_id
                dev.device_type = device_type
                dev.last_seen_at = now
                dev.retention_expires_at = expires
            session.flush()
            session.expunge(dev)
            return dev

    def list_by_session(self, audit_session_id: int) -> List[WirelessDevice]:
        with self._db.session_scope() as session:
            rows = (
                session.query(WirelessDevice)
                .filter_by(audit_session_id=audit_session_id)
                .order_by(desc(WirelessDevice.last_seen_at))
                .all()
            )
            for r in rows:
                session.expunge(r)
            return rows

    def purge_expired(self, reference_time: Optional[datetime] = None) -> int:
        cutoff = reference_time or utc_now()
        with self._db.session_scope() as session:
            expired = (
                session.query(WirelessDevice)
                .filter(
                    WirelessDevice.retention_expires_at.is_not(None),
                    WirelessDevice.retention_expires_at <= cutoff,
                )
                .all()
            )
            count = len(expired)
            for dev in expired:
                session.delete(dev)
            return count


class NetworkObservationRepository:
    """Time-series passive RF and aggregate traffic observations."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def add(
        self,
        audit_session_id: int,
        channel: int,
        signal_dbm: int,
        access_point_id: Optional[int] = None,
        device_id: Optional[int] = None,
        packet_count: int = 0,
        byte_count: int = 0,
        protocol_summary: Optional[Dict[str, Any]] = None,
    ) -> NetworkObservation:
        with self._db.session_scope() as session:
            obs = NetworkObservation(
                audit_session_id=audit_session_id,
                access_point_id=access_point_id,
                device_id=device_id,
                channel=channel,
                signal_dbm=signal_dbm,
                packet_count=packet_count,
                byte_count=byte_count,
                protocol_summary_json=json.dumps(protocol_summary or {}),
                observed_at=utc_now(),
            )
            session.add(obs)
            session.flush()
            session.expunge(obs)
            return obs

    def list_by_session(self, audit_session_id: int, limit: int = 200) -> List[NetworkObservation]:
        with self._db.session_scope() as session:
            rows = (
                session.query(NetworkObservation)
                .filter_by(audit_session_id=audit_session_id)
                .order_by(desc(NetworkObservation.observed_at))
                .limit(limit)
                .all()
            )
            for r in rows:
                session.expunge(r)
            return list(reversed(rows))

    def get_previous_signal(self, audit_session_id: int, access_point_id: int) -> Optional[int]:
        with self._db.session_scope() as session:
            rows = (
                session.query(NetworkObservation)
                .filter_by(audit_session_id=audit_session_id, access_point_id=access_point_id)
                .order_by(desc(NetworkObservation.observed_at))
                .limit(2)
                .all()
            )
            if len(rows) >= 2:
                return rows[1].signal_dbm
            return None

    def list_for_ap(
        self, audit_session_id: int, access_point_id: int, limit: int = 50
    ) -> List[NetworkObservation]:
        """Return chronological passive RF observations for a specific access point."""
        with self._db.session_scope() as session:
            rows = (
                session.query(NetworkObservation)
                .filter_by(audit_session_id=audit_session_id, access_point_id=access_point_id)
                .order_by(desc(NetworkObservation.observed_at))
                .limit(limit)
                .all()
            )
            for r in rows:
                session.expunge(r)
            return list(reversed(rows))
