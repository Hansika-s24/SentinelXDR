"""Pure aggregation: many :class:`ProviderReport`s -> one :class:`Verdict`.

No I/O, no clients — just the policy for combining opinions. Isolating it here
means the "how do we decide something is malicious" logic is unit-testable with
plain dicts and has exactly one place to change.

Policy, kept intentionally simple and explainable:
* Aggregate disposition = the *worst* disposition any provider actually
  returned (max by weight). One credible MALICIOUS outweighs several UNKNOWNs.
* Aggregate score = the max provider score, nudged up when multiple providers
  agree it's bad (corroboration), clamped to 0-100.
"""

from __future__ import annotations

from sentinel_core.schema import (
    Disposition,
    ObservableType,
    ProviderReport,
    Verdict,
)

# Score floor per disposition so a MALICIOUS verdict is never a low number even
# if a provider gave no numeric score.
_DISPOSITION_FLOOR = {
    Disposition.BENIGN: 0,
    Disposition.UNKNOWN: 0,
    Disposition.SUSPICIOUS: 40,
    Disposition.MALICIOUS: 75,
}


def aggregate(
    observable: str, otype: ObservableType, reports: list[ProviderReport]
) -> Verdict:
    """Combine provider reports into an explainable verdict."""
    # Reports that errored out (UNKNOWN + error) don't vote, but we keep them in
    # ``sources`` so the verdict shows who was asked and who couldn't answer.
    voting = [r for r in reports if r.error is None]

    if not voting:
        return Verdict(
            observable=observable,
            type=otype,
            disposition=Disposition.UNKNOWN,
            score=0,
            sources=reports,
            summary=_summary(observable, Disposition.UNKNOWN, 0, voting, reports),
        )

    worst = max((r.disposition for r in voting), key=lambda d: d.weight)
    max_score = max((r.score or 0 for r in voting), default=0)

    # Corroboration bonus: each additional provider that flags it bad adds a few
    # points, capped, so consensus raises confidence without runaway inflation.
    malicious_votes = sum(
        1
        for r in voting
        if r.disposition in (Disposition.MALICIOUS, Disposition.SUSPICIOUS)
    )
    corroboration = min(max(malicious_votes - 1, 0) * 5, 15)

    score = min(max(max_score, _DISPOSITION_FLOOR[worst]) + corroboration, 100)

    return Verdict(
        observable=observable,
        type=otype,
        disposition=worst,
        score=score,
        sources=reports,
        summary=_summary(observable, worst, score, voting, reports),
    )


def _summary(
    observable: str,
    disposition: Disposition,
    score: int,
    voting: list[ProviderReport],
    all_reports: list[ProviderReport],
) -> str:
    flagged = [
        r.provider
        for r in voting
        if r.disposition.weight >= Disposition.SUSPICIOUS.weight
    ]
    asked = len(all_reports)
    answered = len(voting)
    if flagged:
        return (
            f"{observable} scored {score}/100 ({disposition.value}); "
            f"flagged by {', '.join(flagged)} "
            f"({answered}/{asked} providers responded)."
        )
    return (
        f"{observable} scored {score}/100 ({disposition.value}); "
        f"no provider flagged it ({answered}/{asked} providers responded)."
    )
