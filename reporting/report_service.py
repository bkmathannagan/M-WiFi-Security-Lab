"""Professional audit report generation in PDF (ReportLab), Excel (OpenPyXL), and CSV."""

from __future__ import annotations

import csv
import html
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from models.base import utc_now
from models.entities import (
    AccessPoint,
    AuditSession,
    Report,
    SecurityAlert,
    SecurityFinding,
)
from repositories import (
    AccessPointRepository,
    ActivityLogRepository,
    AuditSessionRepository,
    ReportRepository,
    SecurityAlertRepository,
    SecurityFindingRepository,
    SettingsRepository,
    UserRepository,
)
from security.compliance_mapper import ComplianceMapper
from utils.logging_config import get_logger

logger = get_logger("reporting.service")


@dataclass
class AuditReportPayload:
    """Normalized data bundle rendered into PDF, Excel, or CSV reports."""

    title: str
    auditor_name: str
    organization: str
    audit_session: AuditSession
    access_points: List[AccessPoint]
    findings: List[SecurityFinding]
    alerts: List[SecurityAlert]
    overall_risk_score: float
    generated_at: datetime


class ReportService:
    """Builds and persists professional audit reports in PDF, Excel, and CSV."""

    def __init__(
        self,
        user_repo: UserRepository,
        session_repo: AuditSessionRepository,
        ap_repo: AccessPointRepository,
        finding_repo: SecurityFindingRepository,
        alert_repo: SecurityAlertRepository,
        report_repo: ReportRepository,
        settings_repo: SettingsRepository,
        log_repo: ActivityLogRepository,
    ) -> None:
        self._user_repo = user_repo
        self._session_repo = session_repo
        self._ap_repo = ap_repo
        self._finding_repo = finding_repo
        self._alert_repo = alert_repo
        self._report_repo = report_repo
        self._settings_repo = settings_repo
        self._log_repo = log_repo

    def build_payload(
        self, audit_session_id: int, title: Optional[str] = None
    ) -> AuditReportPayload:
        audit_session = self._session_repo.get_by_id(audit_session_id)
        if audit_session is None:
            raise ValueError(f"Audit session {audit_session_id} not found.")

        aps = self._ap_repo.list_by_session(audit_session_id)
        findings = self._finding_repo.list_by_session(audit_session_id)
        alerts = self._alert_repo.list_by_session(audit_session_id)

        non_info = [f.risk_score for f in findings if f.severity != "Info"]
        overall = (
            round(min(100.0, (sum(non_info) / len(non_info)) * 0.6 + max(non_info) * 0.4), 1)
            if non_info
            else (5.0 if findings else 0.0)
        )

        auditor_name = str(self._settings_repo.get("default_auditor_name", "M Designs Auditor"))
        organization = str(self._settings_repo.get("default_organization", "M Designs"))

        return AuditReportPayload(
            title=title or f"Wireless Security Audit Report — {audit_session.title}",
            auditor_name=auditor_name,
            organization=organization,
            audit_session=audit_session,
            access_points=aps,
            findings=findings,
            alerts=alerts,
            overall_risk_score=overall,
            generated_at=utc_now(),
        )

    def generate_pdf(
        self, audit_session_id: int, output_path: Path, title: Optional[str] = None
    ) -> Report:
        """Generate a professional ReportLab PDF audit report with summary charts."""
        payload = self.build_payload(audit_session_id, title)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=A4,
            rightMargin=16 * mm,
            leftMargin=16 * mm,
            topMargin=16 * mm,
            bottomMargin=16 * mm,
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "MTitle",
            parent=styles["Heading1"],
            fontSize=18,
            textColor=colors.HexColor("#059669"),
            spaceAfter=6,
        )
        h2_style = ParagraphStyle(
            "MH2",
            parent=styles["Heading2"],
            fontSize=13,
            textColor=colors.HexColor("#0F172A"),
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = styles["BodyText"]
        small_style = ParagraphStyle("MSmall", parent=styles["BodyText"], fontSize=8.5, leading=11)

        story = [
            Paragraph("M WiFi Security Lab — Wireless Security Audit Report", title_style),
            Paragraph("<i>Powered by M Designs | Authorized Passive Security Assessment</i>", small_style),
            Spacer(1, 8),
        ]

        # Audit metadata table
        meta_rows = [
            ["Report Title", payload.title],
            ["Audit Session", f"#{payload.audit_session.id} — {payload.audit_session.title}"],
            ["Authorization Ref", payload.audit_session.authorization_reference],
            ["Authorized Scope", payload.audit_session.scope_description],
            ["Auditor / Organization", f"{payload.auditor_name} ({payload.organization})"],
            ["Generated (UTC)", payload.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")],
            ["Overall Passive Risk Score", f"{payload.overall_risk_score} / 100"],
            ["Observed APs / Findings / Alerts", f"{len(payload.access_points)} APs | {len(payload.findings)} Findings | {len(payload.alerts)} Alerts"],
        ]
        meta_table = Table(meta_rows, colWidths=[52 * mm, 122 * mm])
        meta_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#ECFDF5")),
                    ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#0F172A")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(meta_table)
        story.append(Spacer(1, 10))

        # Summary Charts (Severity + Protocol + Channel Congestion)
        story.append(Paragraph("Security & RF Posture Charts", h2_style))
        story.append(self._build_severity_chart(payload.findings))
        story.append(Spacer(1, 6))
        story.append(self._build_protocol_chart(payload.access_points))
        story.append(Spacer(1, 6))
        story.append(self._build_channel_chart(payload.access_points))
        story.append(Spacer(1, 10))

        # Wireless Network Inventory Table
        story.append(Paragraph("Wireless Access Point Inventory", h2_style))
        ap_rows = [["SSID", "BSSID", "Ch", "Signal", "Protocol", "Vendor", "Flag"]]
        for ap in payload.access_points[:40]:
            ap_rows.append(
                [
                    ap.ssid[:22],
                    ap.bssid,
                    str(ap.channel),
                    f"{ap.signal_dbm} dBm",
                    ap.security_protocol,
                    ap.vendor[:18],
                    "Rogue" if ap.is_rogue_flagged else "OK",
                ]
            )
        ap_table = Table(ap_rows, colWidths=[34 * mm, 33 * mm, 10 * mm, 18 * mm, 28 * mm, 35 * mm, 16 * mm])
        ap_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ap_table)
        story.append(Spacer(1, 10))

        # Security Findings & Mitigations
        story.append(Paragraph("Security Findings & Recommended Mitigations", h2_style))
        if not payload.findings:
            story.append(Paragraph("No security findings were recorded for this session.", body_style))
        else:
            for idx, finding in enumerate(payload.findings[:35], start=1):
                comp = ComplianceMapper.map_finding(finding)
                story.append(
                    Paragraph(
                        f"<b>{idx}. [{finding.severity}] {finding.title}</b> "
                        f"(Risk: {finding.risk_score}/100 | Evidence: {finding.evidence_type})",
                        small_style,
                    )
                )
                story.append(Paragraph(f"<i>Compliance:</i> {comp.as_compact_string()}", small_style))
                story.append(Paragraph(f"<i>Explanation:</i> {finding.explanation}", small_style))
                story.append(Paragraph(f"<i>Recommendation:</i> {finding.recommendation}", small_style))
                story.append(Spacer(1, 5))

        doc.build(story)
        return self._record_report(payload, "PDF", output_path)

    def generate_excel(
        self, audit_session_id: int, output_path: Path, title: Optional[str] = None
    ) -> Report:
        """Generate a multi-sheet OpenPyXL Excel workbook."""
        payload = self.build_payload(audit_session_id, title)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        wb = Workbook()
        header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
        header_font = Font(color="FFFFFF", bold=True)

        # Sheet 1: Audit Summary
        ws_sum = wb.active
        ws_sum.title = "Audit Summary"
        summary_rows = [
            ("Application", "M WiFi Security Lab (Powered by M Designs)"),
            ("Report Title", payload.title),
            ("Audit Session ID", payload.audit_session.id),
            ("Session Title", payload.audit_session.title),
            ("Authorization Reference", payload.audit_session.authorization_reference),
            ("Authorized Scope", payload.audit_session.scope_description),
            ("Auditor", payload.auditor_name),
            ("Organization", payload.organization),
            ("Generated At (UTC)", payload.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")),
            ("Overall Risk Score", payload.overall_risk_score),
            ("Observed Access Points", len(payload.access_points)),
            ("Security Findings", len(payload.findings)),
            ("Security Alerts", len(payload.alerts)),
        ]
        ws_sum.append(["Field", "Value"])
        self._style_header(ws_sum, header_fill, header_font)
        for k, v in summary_rows:
            ws_sum.append([k, v])
        ws_sum.column_dimensions["A"].width = 28
        ws_sum.column_dimensions["B"].width = 65

        # Sheet 2: Wireless Inventory
        ws_ap = wb.create_sheet("Wireless Inventory")
        ws_ap.append(
            [
                "SSID",
                "BSSID",
                "Vendor",
                "Channel",
                "Frequency (MHz)",
                "Signal (dBm)",
                "Quality (%)",
                "Encryption",
                "Protocol",
                "WPS Observable",
                "Rogue Flagged",
            ]
        )
        self._style_header(ws_ap, header_fill, header_font)
        for ap in payload.access_points:
            ws_ap.append(
                [
                    ap.ssid,
                    ap.bssid,
                    ap.vendor,
                    ap.channel,
                    ap.frequency_mhz,
                    ap.signal_dbm,
                    ap.signal_quality,
                    ap.encryption_type,
                    ap.security_protocol,
                    "Yes" if ap.wps_observable else "No",
                    "Yes" if ap.is_rogue_flagged else "No",
                ]
            )

        # Sheet 3: Security Findings
        ws_find = wb.create_sheet("Security Findings")
        ws_find.append(
            [
                "Code",
                "Title",
                "Category",
                "Severity",
                "Risk Score",
                "Evidence Type",
                "NIST SP 800-153",
                "CIS Controls v8",
                "PCI-DSS v4.0",
                "Explanation",
                "Recommendation",
            ]
        )
        self._style_header(ws_find, header_fill, header_font)
        for f in payload.findings:
            comp = ComplianceMapper.map_finding(f)
            ws_find.append(
                [
                    f.finding_code,
                    f.title,
                    f.category,
                    f.severity,
                    f.risk_score,
                    f.evidence_type,
                    comp.nist_800_153,
                    comp.cis_v8,
                    comp.pci_dss_v4,
                    f.explanation,
                    f.recommendation,
                ]
            )

        # Sheet 4: Security Alerts
        ws_alert = wb.create_sheet("Security Alerts")
        ws_alert.append(["Alert Type", "Severity", "Status", "Title", "Details", "Detected At"])
        self._style_header(ws_alert, header_fill, header_font)
        for a in payload.alerts:
            ws_alert.append(
                [
                    a.alert_type,
                    a.severity,
                    a.status,
                    a.title,
                    a.details,
                    a.detected_at.isoformat() if a.detected_at else "",
                ]
            )

        wb.save(str(output_path))
        return self._record_report(payload, "EXCEL", output_path)

    def generate_csv(
        self, audit_session_id: int, output_path: Path, title: Optional[str] = None
    ) -> Report:
        """Generate a structured CSV audit report containing findings and metadata."""
        payload = self.build_payload(audit_session_id, title)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["M WiFi Security Lab — Audit Report (Powered by M Designs)"])
            writer.writerow(["Title", payload.title])
            writer.writerow(["Auditor", f"{payload.auditor_name} ({payload.organization})"])
            writer.writerow(["Authorization Reference", payload.audit_session.authorization_reference])
            writer.writerow(["Generated (UTC)", payload.generated_at.isoformat()])
            writer.writerow(["Overall Risk Score", payload.overall_risk_score])
            writer.writerow([])
            writer.writerow(
                [
                    "Code",
                    "Severity",
                    "Risk Score",
                    "Category",
                    "Title",
                    "Evidence Type",
                    "Explanation",
                    "Recommendation",
                ]
            )
            for f in payload.findings:
                writer.writerow(
                    [
                        f.finding_code,
                        f.severity,
                        f.risk_score,
                        f.category,
                        f.title,
                        f.evidence_type,
                        f.explanation,
                        f.recommendation,
                    ]
                )

        return self._record_report(payload, "CSV", output_path)

    def generate_html(
        self, audit_session_id: int, output_path: Path, title: Optional[str] = None
    ) -> Report:
        """Generate a self-contained interactive HTML audit report with live filtering."""
        payload = self.build_payload(audit_session_id, title)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        ap_rows_html = []
        for ap in payload.access_points:
            badge_cls = "badge-warn" if ap.is_rogue_flagged else (
                "badge-danger" if ap.security_protocol.upper() in ("OPEN", "WEP") else "badge-ok"
            )
            flag_text = "Rogue Flagged" if ap.is_rogue_flagged else "Normal"
            ap_rows_html.append(
                f"<tr><td>{html.escape(ap.ssid)}</td><td><code>{html.escape(ap.bssid)}</code></td>"
                f"<td>{ap.channel}</td><td>{ap.frequency_mhz} MHz</td><td>{ap.signal_dbm} dBm</td>"
                f"<td>{html.escape(ap.security_protocol)}</td><td>{html.escape(ap.vendor)}</td>"
                f"<td><span class='badge {badge_cls}'>{flag_text}</span></td></tr>"
            )

        findings_html = []
        for f in payload.findings:
            comp = ComplianceMapper.map_finding(f)
            sev_cls = {
                "Critical": "badge-danger",
                "High": "badge-warn",
                "Medium": "badge-warn",
            }.get(f.severity, "badge-ok")
            findings_html.append(
                f"<div class='finding-card'>"
                f"<div class='finding-head'><span class='badge {sev_cls}'>{html.escape(f.severity)}</span> "
                f"<strong>{html.escape(f.title)}</strong> "
                f"<span class='muted'>({html.escape(f.finding_code)} • Risk {f.risk_score:.1f}/100 • {html.escape(f.evidence_type)})</span></div>"
                f"<p class='muted'><strong>Compliance:</strong> {html.escape(comp.as_compact_string())}</p>"
                f"<p><strong>Explanation:</strong> {html.escape(f.explanation)}</p>"
                f"<p><strong>Recommended Mitigation:</strong> {html.escape(f.recommendation)}</p>"
                f"</div>"
            )

        doc_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(payload.title)} — M WiFi Security Lab</title>
<style>
  :root {{ --bg:#0F172A; --surface:#1E293B; --border:#334155; --text:#F8FAFC; --muted:#94A3B8; --primary:#059669; --accent:#FBBF24; --danger:#EF4444; }}
  body.light {{ --bg:#ECFDF5; --surface:#FFFFFF; --border:#CBD5E1; --text:#0F172A; --muted:#475569; }}
  body {{ font-family: Segoe UI, Inter, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 28px; }}
  .container {{ max-width: 1120px; margin: auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:2px solid var(--primary); padding-bottom:14px; margin-bottom:20px; }}
  .brand {{ color: var(--primary); font-weight:800; font-size:22px; }}
  .muted {{ color: var(--muted); font-size:13px; }}
  .btn {{ background: var(--primary); color:#fff; border:none; border-radius:6px; padding:8px 14px; cursor:pointer; font-weight:600; }}
  .kpis {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background: var(--surface); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi-val {{ font-size:26px; font-weight:800; margin-top:4px; }}
  input.search {{ width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background: var(--bg); color: var(--text); margin-bottom:12px; box-sizing:border-box; }}
  table {{ width:100%; border-collapse:collapse; background: var(--surface); border-radius:8px; overflow:hidden; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--border); text-align:left; font-size:13px; }}
  th {{ background: rgba(5,150,105,0.16); font-size:12px; text-transform:uppercase; }}
  .badge {{ padding:3px 8px; border-radius:999px; font-size:11px; font-weight:700; display:inline-block; }}
  .badge-ok {{ background:#059669; color:#fff; }}
  .badge-warn {{ background:#FBBF24; color:#0F172A; }}
  .badge-danger {{ background:#EF4444; color:#fff; }}
  .finding-card {{ background: var(--surface); border:1px solid var(--border); border-left:4px solid var(--primary); border-radius:8px; padding:14px; margin-bottom:12px; }}
  .finding-head {{ margin-bottom:8px; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="brand">M WiFi Security Lab — Interactive Audit Report</div>
      <div class="muted">{html.escape(payload.title)} • Powered by M Designs</div>
    </div>
    <button class="btn" onclick="document.body.classList.toggle('light')">Toggle Light / Dark</button>
  </div>

  <div class="kpis">
    <div class="card"><div class="muted">OVERALL RISK SCORE</div><div class="kpi-val">{payload.overall_risk_score:.1f} / 100</div></div>
    <div class="card"><div class="muted">OBSERVED ACCESS POINTS</div><div class="kpi-val">{len(payload.access_points)}</div></div>
    <div class="card"><div class="muted">SECURITY FINDINGS</div><div class="kpi-val">{len(payload.findings)}</div></div>
    <div class="card"><div class="muted">SECURITY ALERTS</div><div class="kpi-val">{len(payload.alerts)}</div></div>
  </div>

  <div class="card" style="margin-bottom:20px;">
    <strong>Auditor:</strong> {html.escape(payload.auditor_name)} ({html.escape(payload.organization)}) &nbsp;|&nbsp;
    <strong>Authorization Ref:</strong> {html.escape(payload.audit_session.authorization_reference)} &nbsp;|&nbsp;
    <strong>Generated:</strong> {payload.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")}
    <div class="muted" style="margin-top:6px;"><strong>Scope:</strong> {html.escape(payload.audit_session.scope_description)}</div>
  </div>

  <h2>Wireless Access Point Inventory</h2>
  <input class="search" id="apSearch" placeholder="Filter APs by SSID, BSSID, protocol, or vendor..." onkeyup="filterAPs()" />
  <table id="apTable">
    <thead><tr><th>SSID</th><th>BSSID</th><th>Ch</th><th>Freq</th><th>Signal</th><th>Protocol</th><th>Vendor</th><th>Status</th></tr></thead>
    <tbody>{''.join(ap_rows_html)}</tbody>
  </table>

  <h2 style="margin-top:26px;">Passive Security Findings &amp; Mitigations</h2>
  {''.join(findings_html) or '<p class="muted">No security findings recorded.</p>'}
</div>
<script>
function filterAPs() {{
  const q = document.getElementById('apSearch').value.toLowerCase();
  const rows = document.querySelectorAll('#apTable tbody tr');
  rows.forEach(r => {{ r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none'; }});
}}
</script>
</body>
</html>"""

        output_path.write_text(doc_html, encoding="utf-8")
        return self._record_report(payload, "HTML", output_path)

    def _record_report(
        self, payload: AuditReportPayload, fmt: str, output_path: Path
    ) -> Report:
        user = self._user_repo.get_default_user()
        rep = self._report_repo.create(
            audit_session_id=payload.audit_session.id,
            title=payload.title,
            report_format=fmt,
            file_path=str(output_path),
            findings_count=len(payload.findings),
            overall_risk_score=payload.overall_risk_score,
            generated_by_user_id=user.id,
        )
        self._log_repo.log(
            action="REPORT_GENERATED",
            module="reporting",
            message=f"Generated {fmt} audit report at {output_path}",
            user_id=user.id,
            audit_session_id=payload.audit_session.id,
        )
        logger.info("Generated %s report: %s", fmt, output_path)
        return rep

    @staticmethod
    def _style_header(sheet, fill: PatternFill, font: Font) -> None:
        for cell in sheet[1]:
            cell.fill = fill
            cell.font = font
            cell.alignment = Alignment(horizontal="left", vertical="center")

    @staticmethod
    def _build_severity_chart(findings: List[SecurityFinding]) -> Drawing:
        counts = Counter(f.severity for f in findings)
        labels = ["Critical", "High", "Medium", "Low", "Info"]
        values = [counts.get(lbl, 0) for lbl in labels]

        drawing = Drawing(420, 140)
        chart = VerticalBarChart()
        chart.x = 35
        chart.y = 25
        chart.height = 95
        chart.width = 360
        chart.data = [values]
        chart.categoryAxis.categoryNames = labels
        chart.valueAxis.valueMin = 0
        chart.valueAxis.valueMax = max(5, max(values) + 1)
        chart.valueAxis.valueStep = max(1, (max(values) + 1) // 5 or 1)
        chart.bars[0].fillColor = colors.HexColor("#059669")
        drawing.add(chart)
        drawing.add(
            String(130, 126, "Passive Findings Distribution by Severity", fontSize=9, fillColor=colors.HexColor("#0F172A"))
        )
        return drawing

    @staticmethod
    def _build_protocol_chart(access_points: List[AccessPoint]) -> Drawing:
        counts = Counter(ap.security_protocol for ap in access_points)
        labels = list(counts.keys())[:7] or ["None"]
        values = [counts.get(lbl, 0) for lbl in labels]

        drawing = Drawing(420, 130)
        chart = VerticalBarChart()
        chart.x = 35
        chart.y = 22
        chart.height = 88
        chart.width = 360
        chart.data = [values]
        chart.categoryAxis.categoryNames = [lbl[:12] for lbl in labels]
        chart.valueAxis.valueMin = 0
        chart.valueAxis.valueMax = max(5, max(values) + 1)
        chart.valueAxis.valueStep = max(1, (max(values) + 1) // 5 or 1)
        chart.bars[0].fillColor = colors.HexColor("#3B82F6")
        drawing.add(chart)
        drawing.add(
            String(135, 116, "Security Protocol Distribution (Observed APs)", fontSize=9, fillColor=colors.HexColor("#0F172A"))
        )
        return drawing

    @staticmethod
    def _build_channel_chart(access_points: List[AccessPoint]) -> Drawing:
        counts = Counter(ap.channel for ap in access_points if ap.channel > 0)
        sorted_ch = sorted(counts.keys())[:10]
        labels = [f"Ch {c}" for c in sorted_ch] or ["None"]
        values = [counts[c] for c in sorted_ch] or [0]

        drawing = Drawing(420, 130)
        chart = VerticalBarChart()
        chart.x = 35
        chart.y = 22
        chart.height = 88
        chart.width = 360
        chart.data = [values]
        chart.categoryAxis.categoryNames = labels
        chart.valueAxis.valueMin = 0
        chart.valueAxis.valueMax = max(5, max(values) + 1)
        chart.valueAxis.valueStep = max(1, (max(values) + 1) // 5 or 1)
        chart.bars[0].fillColor = colors.HexColor("#FBBF24")
        drawing.add(chart)
        drawing.add(
            String(135, 116, "Wireless Channel Congestion (APs per Channel)", fontSize=9, fillColor=colors.HexColor("#0F172A"))
        )
        return drawing
