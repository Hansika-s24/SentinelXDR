"""Builds a technique -> detected? -> which-rule coverage report and writes it as
a CI artifact. Also asserts full coverage of the catalogue so a silently-dropped
detection fails the build."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from .catalog import DETECTIONS
from .conftest import load_fixture
from .pipeline import DetectionPipeline

pytestmark = pytest.mark.anyio

_REPORT = Path(__file__).parent / "coverage_report.json"


async def test_build_coverage_report(db, tmp_path):
    rows = []
    for detection in DETECTIONS:
        # Each detection gets its own DB so incidents don't bleed across cases.
        from incident.infrastructure.db.base import Database

        dsn = (
            f"sqlite+aiosqlite:///{(tmp_path / (detection.technique + '.db')).as_posix()}"
        )
        case_db = Database(dsn)
        await case_db.create_all()
        pipeline = DetectionPipeline(case_db, verdicts=list(detection.seed_verdicts))
        result = await pipeline.run([(detection.source, load_fixture(detection.fixture))])
        await case_db.dispose()

        detected = detection.expected_rule in result.rule_ids()
        rows.append(
            {
                "technique": detection.technique,
                "name": detection.name,
                "source": detection.source.value,
                "atomic_test": detection.atomic_test,
                "detected": detected,
                "rule_fired": detection.expected_rule if detected else None,
                "mapped_techniques": sorted(result.techniques()),
            }
        )

    report = {
        "total": len(rows),
        "detected": sum(1 for r in rows if r["detected"]),
        "coverage_pct": round(100 * sum(r["detected"] for r in rows) / len(rows), 1),
        "detections": rows,
    }
    _REPORT.write_text(json.dumps(report, indent=2))

    # Print a human-readable table (visible in CI logs).
    print("\nDetection coverage:")
    for r in rows:
        mark = "PASS" if r["detected"] else "MISS"
        rule = r["rule_fired"] or "(none)"
        print(f"  [{mark}] {r['technique']:<12} {r['name']:<34} -> {rule}")
    print(f"Coverage: {report['detected']}/{report['total']} ({report['coverage_pct']}%)")

    # Every catalogued technique must be detected.
    assert report["detected"] == report["total"], "some techniques are not detected"
