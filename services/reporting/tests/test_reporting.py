"""Reporting tests. Determinism is the key property: same incidents + same clock
=> identical HTML. The renderer used here is the HTML fallback (no native deps)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi.testclient import TestClient
from reporting.application.service import ReportingService
from reporting.domain.report import compute_stats
from reporting.infrastructure.pdf import HtmlRenderer
from reporting.main import create_app
from sentinel_core.schema import Incident, MitreTechnique, Severity, Signal

FIXED = datetime(2024, 6, 1, 9, 0, tzinfo=UTC)


def _incident(title: str, sev: Severity, risk: int, host: str, tid: str) -> Incident:
    sig = Signal(
        rule_id="R", title=title, severity=sev, mitre=[MitreTechnique(technique_id=tid)]
    )
    return Incident(
        incident_id=uuid.uuid4(),
        title=title,
        severity=sev,
        risk_score=risk,
        signals=[sig],
        asset_hostname=host,
    )


def _incidents() -> list[Incident]:
    return [
        _incident("C2 beacon", Severity.CRITICAL, 92, "web01", "T1071"),
        _incident("Brute force", Severity.HIGH, 78, "web01", "T1110"),
        _incident("Recon", Severity.MEDIUM, 55, "db01", "T1046"),
    ]


def test_stats_are_correct():
    stats = compute_stats(_incidents())
    assert stats.total_incidents == 3
    assert stats.by_severity["critical"] == 1
    assert stats.average_risk == round((92 + 78 + 55) / 3, 1)
    assert stats.attack_coverage["T1071"] == 1
    assert stats.top_assets[0] == ("web01", 2)  # web01 appears twice


def test_html_is_deterministic():
    service = ReportingService(HtmlRenderer())
    a = service.build_html(_incidents(), generated_at=FIXED, title="Q2 Report")
    b = service.build_html(_incidents(), generated_at=FIXED, title="Q2 Report")
    assert a == b  # byte-identical for identical input
    assert "Q2 Report" in a
    assert "C2 beacon" in a
    assert "T1071" in a


def test_empty_report_does_not_crash():
    service = ReportingService(HtmlRenderer())
    html = service.build_html([], generated_at=FIXED, title="Empty")
    assert "No incidents" in html


def test_api_report_and_stats_endpoints():
    app = create_app()
    with TestClient(app) as client:
        payload = {
            "title": "Weekly",
            "incidents": [i.model_dump(mode="json") for i in _incidents()],
        }
        stats = client.post("/api/v1/report/stats", json=payload)
        assert stats.status_code == 200
        assert stats.json()["total_incidents"] == 3

        report = client.post("/api/v1/report", json=payload)
        assert report.status_code == 200
        # Fallback renderer => HTML; in Docker with WeasyPrint this is a PDF.
        assert report.headers["content-type"].startswith(("text/html", "application/pdf"))
        assert b"Weekly" in report.content
