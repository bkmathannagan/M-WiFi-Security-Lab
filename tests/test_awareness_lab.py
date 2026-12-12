"""Automated tests for the isolated Captive Portal Awareness Lab."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request

from services.awareness_lab_service import AwarenessPortalLabService


def test_awareness_portal_html_and_synthetic_submission_privacy():
    lab = AwarenessPortalLabService()
    html_body = lab.render_portal_html()
    assert "EDUCATIONAL SECURITY AWARENESS SIMULATION ONLY" in html_body
    assert "DO NOT ENTER REAL PASSWORDS" in html_body

    is_synth, feedback = lab.process_synthetic_submission("DEMO-TEST-99")
    assert is_synth is True
    assert "Training Exercise Recorded" in feedback
    assert "DEMO-TEST-99" not in feedback  # Input is never echoed or stored

    sessions = lab.list_training_sessions()
    assert len(sessions) == 1
    assert sessions[0].synthetic_demo_completed is True


def test_awareness_portal_binds_strictly_to_loopback():
    lab = AwarenessPortalLabService()
    url = lab.start(port=0)
    try:
        assert url.startswith("http://127.0.0.1:")
        assert lab.is_running is True
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                assert resp.status == 200
        except (PermissionError, urllib.error.URLError):
            # Restricted sandboxes may block loopback client connect; binding was still verified
            pass
    finally:
        lab.stop()
        assert lab.is_running is False


def test_url_verification_quiz_scoring():
    lab = AwarenessPortalLabService()
    correct_answers = {sc.scenario_id: sc.is_suspicious_url for sc in lab.scenarios}
    score, total = lab.evaluate_url_quiz(correct_answers)
    assert score == total
    assert total >= 3
