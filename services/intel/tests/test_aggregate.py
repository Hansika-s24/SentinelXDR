"""Unit tests for the pure aggregation policy — no I/O, plain reports in."""

from __future__ import annotations

from intel.domain.aggregate import aggregate
from sentinel_core.schema import Disposition, ObservableType, ProviderReport


def _r(
    provider: str, disp: Disposition, score: int | None = None, error: str | None = None
):
    return ProviderReport(provider=provider, disposition=disp, score=score, error=error)


def test_worst_disposition_wins():
    reports = [
        _r("a", Disposition.BENIGN, 0),
        _r("b", Disposition.MALICIOUS, 90),
        _r("c", Disposition.UNKNOWN),
    ]
    verdict = aggregate("1.2.3.4", ObservableType.IP, reports)
    assert verdict.disposition is Disposition.MALICIOUS
    assert verdict.score >= 90


def test_errored_reports_do_not_vote_but_are_retained():
    reports = [
        _r("down", Disposition.UNKNOWN, error="lookup error: boom"),
        _r("ok", Disposition.BENIGN, 0),
    ]
    verdict = aggregate("8.8.8.8", ObservableType.IP, reports)
    assert verdict.disposition is Disposition.BENIGN
    # The failed provider is still listed so the verdict shows who was asked.
    assert "down" in verdict.provider_names()


def test_all_errors_yields_unknown_not_benign():
    reports = [
        _r("a", Disposition.UNKNOWN, error="x"),
        _r("b", Disposition.UNKNOWN, error="y"),
    ]
    verdict = aggregate("9.9.9.9", ObservableType.IP, reports)
    assert verdict.disposition is Disposition.UNKNOWN
    assert verdict.score == 0


def test_corroboration_raises_score():
    one = aggregate("h", ObservableType.HASH, [_r("a", Disposition.MALICIOUS, 75)])
    many = aggregate(
        "h",
        ObservableType.HASH,
        [
            _r("a", Disposition.MALICIOUS, 75),
            _r("b", Disposition.MALICIOUS, 75),
            _r("c", Disposition.SUSPICIOUS, 50),
        ],
    )
    assert many.score > one.score


def test_malicious_has_score_floor_even_without_numeric_score():
    verdict = aggregate("x", ObservableType.IP, [_r("a", Disposition.MALICIOUS)])
    assert verdict.score >= 75
