"""Executive report generation (pure, deterministic).

Given a set of incidents and a fixed ``generated_at``, produce report stats and a
self-contained HTML document. No I/O, no clock reads inside — determinism is what
makes the report testable (same input => byte-identical HTML) and is why the
timestamp is injected rather than read from ``now()``.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from html import escape

from pydantic import BaseModel
from sentinel_core.schema import Incident, Severity

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFORMATIONAL,
]


class ReportStats(BaseModel):
    total_incidents: int
    by_severity: dict[str, int]
    average_risk: float
    attack_coverage: dict[str, int]  # technique_id -> incident count
    top_assets: list[tuple[str, int]]  # (hostname, incident count)


def compute_stats(incidents: list[Incident]) -> ReportStats:
    by_severity = Counter(i.severity.value for i in incidents)
    avg = (
        round(sum(i.risk_score for i in incidents) / len(incidents), 1)
        if incidents
        else 0.0
    )

    coverage: Counter[str] = Counter()
    for incident in incidents:
        techniques = {m.technique_id for s in incident.signals for m in s.mitre}
        coverage.update(techniques)

    assets = Counter(i.asset_hostname for i in incidents if i.asset_hostname)

    return ReportStats(
        total_incidents=len(incidents),
        by_severity={s.value: by_severity.get(s.value, 0) for s in _SEVERITY_ORDER},
        average_risk=avg,
        attack_coverage=dict(coverage.most_common()),
        top_assets=assets.most_common(5),
    )


def render_html(
    incidents: list[Incident], stats: ReportStats, *, generated_at: datetime, title: str
) -> str:
    """Render a self-contained HTML report (WeasyPrint-ready)."""
    rows = "".join(
        f"<tr><td>{escape(i.title)}</td>"
        f"<td class='sev sev-{i.severity.value}'>{i.severity.value}</td>"
        f"<td>{i.risk_score}</td>"
        f"<td>{escape(i.asset_hostname or '—')}</td>"
        f"<td>{len(i.signals)}</td></tr>"
        for i in sorted(incidents, key=lambda x: x.risk_score, reverse=True)
    )
    sev_cards = "".join(
        f"<div class='card'><div class='n'>{count}</div>"
        f"<div class='l sev-{sev}'>{sev}</div></div>"
        for sev, count in stats.by_severity.items()
    )
    coverage = (
        "".join(
            f"<li><span class='tid'>{escape(tid)}</span> "
            f"<span class='bar' style='width:{min(cnt * 30, 240)}px'></span> {cnt}</li>"
            for tid, cnt in list(stats.attack_coverage.items())[:12]
        )
        or "<li>No ATT&CK techniques observed.</li>"
    )
    assets = (
        "".join(
            f"<li>{escape(host)} — {cnt} incident(s)</li>"
            for host, cnt in stats.top_assets
        )
        or "<li>No assets involved.</li>"
    )

    return _TEMPLATE.format(
        title=escape(title),
        generated=generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        total=stats.total_incidents,
        avg_risk=stats.average_risk,
        sev_cards=sev_cards,
        rows=rows or "<tr><td colspan='5'>No incidents in this period.</td></tr>",
        coverage=coverage,
        assets=assets,
    )


_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8"><style>
  @page {{ size: A4; margin: 2cm; }}
  body {{ font-family: 'Helvetica Neue', Arial, sans-serif; color: #1a1f36; }}
  h1 {{ font-size: 24px; margin: 0; }}
  .sub {{ color: #6b7280; margin: 4px 0 24px; }}
  .cards {{ display: flex; gap: 12px; margin: 16px 0; }}
  .card {{ border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px 16px;
           text-align: center; }}
  .card .n {{ font-size: 26px; font-weight: 700; }}
  .card .l {{ font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
  h2 {{ font-size: 16px; margin-top: 28px; padding-bottom: 6px;
        border-bottom: 2px solid #eef2f7; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #eef2f7; }}
  th {{ color: #6b7280; text-transform: uppercase; font-size: 10px; }}
  .sev {{ font-weight: 600; }}
  .sev-critical {{ color: #b91c1c; }} .sev-high {{ color: #d97706; }}
  .sev-medium {{ color: #2563eb; }} .sev-low {{ color: #059669; }}
  ul {{ list-style: none; padding: 0; font-size: 12px; }}
  ul li {{ padding: 4px 0; }}
  .tid {{ display: inline-block; width: 90px; font-family: monospace; }}
  .bar {{ display: inline-block; height: 10px; background: #6366f1;
          border-radius: 3px; vertical-align: middle; }}
</style></head><body>
  <h1>{title}</h1>
  <div class="sub">SentinelXDR executive report · generated {generated}</div>
  <div class="cards">
    <div class="card"><div class="n">{total}</div><div class="l">Incidents</div></div>
    <div class="card"><div class="n">{avg_risk}</div><div class="l">Avg risk</div></div>
    {sev_cards}
  </div>
  <h2>Incidents by risk</h2>
  <table><thead><tr><th>Title</th><th>Severity</th><th>Risk</th><th>Asset</th><th>Signals</th></tr></thead>
  <tbody>{rows}</tbody></table>
  <h2>MITRE ATT&CK coverage</h2><ul>{coverage}</ul>
  <h2>Top affected assets</h2><ul>{assets}</ul>
</body></html>"""
