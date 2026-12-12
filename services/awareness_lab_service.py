"""Isolated Captive Portal Awareness Lab Service (127.0.0.1 loopback only).

STRICT SAFETY GUARANTEE:
- Binds strictly to 127.0.0.1 (never exposed to LAN or wireless interfaces).
- Displays unmistakable educational warning banners.
- Accepts synthetic demonstration tokens ONLY — never logs, stores, or transmits
  real passwords, personal credentials, or third-party impersonation pages.
"""

from __future__ import annotations

import csv
import html
import threading
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import parse_qs

from models.base import utc_now
from repositories import ActivityLogRepository
from utils.logging_config import get_logger

logger = get_logger("services.awareness_lab")


@dataclass
class TrainingScenario:
    """Educational phishing-awareness demonstration module."""

    scenario_id: str
    title: str
    category: str
    description: str
    sample_url: str
    is_suspicious_url: bool
    red_flags: List[str]
    safe_practices: List[str]


@dataclass
class TrainingSessionRecord:
    """Summary of a completed cybersecurity awareness training exercise."""

    participant_label: str
    scenario_title: str
    url_quiz_score: int
    url_quiz_total: int
    synthetic_demo_completed: bool
    completed_at: datetime = field(default_factory=utc_now)


AWARENESS_SCENARIOS: List[TrainingScenario] = [
    TrainingScenario(
        scenario_id="generic_hotspot_banner",
        title="Public Wi-Fi Captive Portal Awareness",
        category="Captive Portal Red Flags",
        description=(
            "Demonstrates how legitimate public Wi-Fi portals differ from suspicious "
            "portals that unexpectedly request corporate or email passwords."
        ),
        sample_url="http://free-airport-wifi-login.example.invalid/auth",
        is_suspicious_url=True,
        red_flags=[
            "Unencrypted HTTP connection requesting sensitive account credentials.",
            "Unrelated domain name claiming to be an official corporate or router portal.",
            "Urgent language demanding immediate password entry or file download.",
        ],
        safe_practices=[
            "Never enter corporate, banking, or personal email passwords into a Wi-Fi captive portal.",
            "Verify the domain and TLS certificate before entering any information.",
            "Use a trusted VPN on public wireless networks.",
        ],
    ),
    TrainingScenario(
        scenario_id="router_update_awareness",
        title="Unexpected Firmware Update Prompt Awareness",
        category="Social Engineering Defense",
        description=(
            "Teaches users to recognize fake router maintenance prompts that ask for "
            "Wi-Fi Pre-Shared Keys (PSKs) through a web browser."
        ),
        sample_url="http://192-168-1-1-router-update.example.invalid/upgrade",
        is_suspicious_url=True,
        red_flags=[
            "Legitimate routers never ask for the Wi-Fi passphrase via a captive portal popup.",
            "Hyphenated lookalike hostname mimicking a private IP address.",
            "Unexpected browser redirect immediately after a brief Wi-Fi disconnect.",
        ],
        safe_practices=[
            "Verify router administration only by manually typing the known gateway IP.",
            "Report unexpected captive portals on corporate Wi-Fi to IT Security immediately.",
        ],
    ),
    TrainingScenario(
        scenario_id="url_verification_drill",
        title="URL & Domain Verification Drill",
        category="URL Verification Training",
        description=(
            "Interactive awareness check helping trainees distinguish legitimate "
            "HTTPS corporate portals from deceptive lookalike domains."
        ),
        sample_url="https://portal.mdesigns.example/guest-terms",
        is_suspicious_url=False,
        red_flags=[
            "Watch for typosquatting, extra subdomains, and missing HTTPS padlock indicators.",
        ],
        safe_practices=[
            "Inspect the registered root domain (rightmost labels before the path).",
            "Confirm HTTPS is active and certificate matches the expected organization.",
        ],
    ),
]


class AwarenessPortalLabService:
    """Manages an isolated localhost-only educational awareness portal and training reports."""

    BIND_HOST = "127.0.0.1"

    def __init__(self, log_repo: Optional[ActivityLogRepository] = None) -> None:
        self._log_repo = log_repo
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._port: int = 0
        self._active_scenario: TrainingScenario = AWARENESS_SCENARIOS[0]
        self._sessions: List[TrainingSessionRecord] = []

    @property
    def is_running(self) -> bool:
        return self._server is not None

    @property
    def url(self) -> str:
        if not self._server:
            return ""
        return f"http://{self.BIND_HOST}:{self._port}/"

    @property
    def scenarios(self) -> List[TrainingScenario]:
        return list(AWARENESS_SCENARIOS)

    @property
    def active_scenario(self) -> TrainingScenario:
        return self._active_scenario

    def set_scenario(self, scenario_id: str) -> TrainingScenario:
        for sc in AWARENESS_SCENARIOS:
            if sc.scenario_id == scenario_id:
                self._active_scenario = sc
                return sc
        raise ValueError(f"Unknown training scenario: {scenario_id}")

    def start(self, port: int = 8765) -> str:
        """Start the isolated 127.0.0.1 educational awareness portal."""
        if self._server is not None:
            return self.url

        service_ref = self

        class _AwarenessHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                # Suppress default stderr logging; never log form values
                return

            def do_GET(self) -> None:
                body = service_ref.render_portal_html().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                # Read and discard any submitted values; NEVER store or log credentials
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(min(length, 4096)).decode("utf-8", errors="ignore")
                parsed = parse_qs(raw_body)
                synthetic_code = (parsed.get("synthetic_code", [""])[0] or "").strip()
                _, feedback_html = service_ref.process_synthetic_submission(synthetic_code)
                response_html = feedback_html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(response_html)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(response_html)

        # Bind strictly to 127.0.0.1; fall back to ephemeral port 0 if busy
        try:
            self._server = ThreadingHTTPServer((self.BIND_HOST, int(port)), _AwarenessHandler)
        except OSError:
            self._server = ThreadingHTTPServer((self.BIND_HOST, 0), _AwarenessHandler)

        self._port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="AwarenessPortalLab", daemon=True
        )
        self._thread.start()

        if self._log_repo:
            self._log_repo.log(
                action="AWARENESS_LAB_STARTED",
                module="awareness_lab",
                message=f"Isolated local awareness portal started on {self.url}",
            )
        logger.info("Awareness portal lab started on %s", self.url)
        return self.url

    def stop(self) -> None:
        """Stop the local awareness portal cleanly."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self._port = 0
            if self._log_repo:
                self._log_repo.log(
                    action="AWARENESS_LAB_STOPPED",
                    module="awareness_lab",
                    message="Isolated local awareness portal stopped.",
                )
            logger.info("Awareness portal lab stopped")

    def process_synthetic_submission(self, synthetic_code: str) -> tuple[bool, str]:
        """Validate a synthetic demo token without storing or echoing the input."""
        is_synthetic = (synthetic_code or "").strip().upper().startswith("DEMO-")
        self.record_training_session(
            participant_label="Local Awareness Trainee",
            scenario_title=self._active_scenario.title,
            url_quiz_score=1 if is_synthetic else 0,
            url_quiz_total=1,
            synthetic_demo_completed=True,
        )
        return is_synthetic, self.render_feedback_html(is_synthetic)

    def evaluate_url_quiz(self, answers: Dict[str, bool]) -> tuple[int, int]:
        """Score user answers on whether each scenario sample_url is suspicious."""
        correct = 0
        total = len(AWARENESS_SCENARIOS)
        for sc in AWARENESS_SCENARIOS:
            if answers.get(sc.scenario_id) == sc.is_suspicious_url:
                correct += 1
        return correct, total

    def record_training_session(
        self,
        participant_label: str,
        scenario_title: str,
        url_quiz_score: int,
        url_quiz_total: int,
        synthetic_demo_completed: bool = True,
    ) -> TrainingSessionRecord:
        record = TrainingSessionRecord(
            participant_label=participant_label.strip() or "Trainee",
            scenario_title=scenario_title,
            url_quiz_score=url_quiz_score,
            url_quiz_total=url_quiz_total,
            synthetic_demo_completed=synthetic_demo_completed,
        )
        self._sessions.append(record)
        return record

    def list_training_sessions(self) -> List[TrainingSessionRecord]:
        return list(self._sessions)

    def export_training_report_csv(self, output_path: Path) -> Path:
        """Export recorded awareness training sessions to CSV (contains zero credentials)."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["M WiFi Security Lab — Captive Portal Awareness Training Report"])
            writer.writerow(
                ["Participant Label", "Scenario", "URL Quiz Score", "URL Quiz Total", "Synthetic Demo Completed", "Completed At (UTC)"]
            )
            for rec in self._sessions:
                writer.writerow(
                    [
                        rec.participant_label,
                        rec.scenario_title,
                        rec.url_quiz_score,
                        rec.url_quiz_total,
                        "Yes" if rec.synthetic_demo_completed else "No",
                        rec.completed_at.isoformat(),
                    ]
                )
        return output_path

    def render_portal_html(self) -> str:
        """Render the safe, watermarked educational demonstration portal HTML."""
        sc = self._active_scenario
        flags_li = "".join(f"<li>{html.escape(f)}</li>" for f in sc.red_flags)
        tips_li = "".join(f"<li>{html.escape(t)}</li>" for t in sc.safe_practices)
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>M WiFi Security Lab — Captive Portal Awareness Training</title>
<style>
  body {{ font-family: Segoe UI, sans-serif; background: #0F172A; color: #F8FAFC; margin: 0; padding: 24px; }}
  .banner {{ background: #FBBF24; color: #0F172A; padding: 14px 20px; border-radius: 8px; font-weight: 700; margin-bottom: 20px; }}
  .card {{ background: #1E293B; border: 1px solid #334155; border-radius: 10px; padding: 20px; max-width: 720px; margin: 0 auto 20px auto; }}
  h1, h2 {{ color: #10B981; margin-top: 0; }}
  .url-box {{ background: #0F172A; padding: 10px 14px; border-radius: 6px; font-family: monospace; color: #FBBF24; }}
  input {{ width: 100%; padding: 10px; margin: 8px 0 14px 0; border-radius: 6px; border: 1px solid #475569; background: #0F172A; color: #F8FAFC; box-sizing: border-box; }}
  button {{ background: #059669; color: #fff; border: none; padding: 10px 18px; border-radius: 6px; font-weight: 600; cursor: pointer; }}
</style>
</head>
<body>
  <div class="card">
    <div class="banner">
      EDUCATIONAL SECURITY AWARENESS SIMULATION ONLY — DO NOT ENTER REAL PASSWORDS.
      This isolated localhost demo (127.0.0.1) is powered by M WiFi Security Lab (M Designs).
      No credentials are collected, stored, or transmitted.
    </div>
    <h1>{html.escape(sc.title)}</h1>
    <p>{html.escape(sc.description)}</p>
    <p><strong>Simulated URL Example:</strong></p>
    <div class="url-box">{html.escape(sc.sample_url)}</div>
    <h2>Red Flags to Spot</h2>
    <ul>{flags_li}</ul>
    <h2>Defensive Best Practices</h2>
    <ul>{tips_li}</ul>
    <h2>Synthetic Demonstration Form (No Real Data)</h2>
    <form method="POST" action="/">
      <label for="synthetic_code">Enter Synthetic Demo Token (e.g., <code>DEMO-2026</code>):</label>
      <input id="synthetic_code" name="synthetic_code" type="text" placeholder="DEMO-2026" autocomplete="off" />
      <button type="submit">Complete Awareness Exercise</button>
    </form>
  </div>
</body>
</html>"""

    def render_feedback_html(self, used_synthetic_token: bool) -> str:
        msg = (
            "Great job! You used a safe synthetic demo token and verified the awareness banner."
            if used_synthetic_token
            else "Reminder: Always use synthetic tokens (prefix DEMO-) in training labs and never enter real credentials."
        )
        return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Awareness Exercise Complete</title>
<style>body {{ font-family: Segoe UI, sans-serif; background: #0F172A; color: #F8FAFC; padding: 32px; }}
.card {{ background: #1E293B; border-radius: 10px; padding: 24px; max-width: 640px; margin: auto; }}
h1 {{ color: #10B981; }} a {{ color: #FBBF24; }}</style></head>
<body><div class="card">
  <h1>Training Exercise Recorded</h1>
  <p>{html.escape(msg)}</p>
  <p><strong>Privacy Guarantee:</strong> Your form input was immediately discarded and was not logged or stored.</p>
  <p><a href="/">Return to Awareness Lab</a></p>
</div></body></html>"""
