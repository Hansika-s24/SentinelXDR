"""Reporting use case: incidents -> rendered report bytes.

Thin orchestration over the pure builder and the pluggable renderer. The clock is
passed in (never read here) so a caller/test can produce a deterministic report.
"""

from __future__ import annotations

from datetime import datetime

from sentinel_core.schema import Incident

from ..domain.report import compute_stats, render_html
from ..infrastructure.pdf import PdfRenderer


class ReportingService:
    def __init__(self, renderer: PdfRenderer) -> None:
        self._renderer = renderer

    @property
    def media_type(self) -> str:
        return self._renderer.media_type

    def build_html(
        self, incidents: list[Incident], *, generated_at: datetime, title: str
    ) -> str:
        stats = compute_stats(incidents)
        return render_html(incidents, stats, generated_at=generated_at, title=title)

    def build_report(
        self, incidents: list[Incident], *, generated_at: datetime, title: str
    ) -> bytes:
        html = self.build_html(incidents, generated_at=generated_at, title=title)
        return self._renderer.render(html)
