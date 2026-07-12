"""Pure enrichment: fold intel verdicts + GeoIP into a UnifiedEvent.

No I/O — the caller supplies the already-fetched verdicts and country lookups.
That keeps the *decision* logic (what tags to add, when to bump severity)
trivially testable and separate from the network plumbing.
"""

from __future__ import annotations

from collections.abc import Callable

from sentinel_core.schema import (
    Disposition,
    Severity,
    UnifiedEvent,
    Verdict,
)


def enrich_event(
    event: UnifiedEvent,
    verdicts: list[Verdict],
    geo_lookup: Callable[[str], str | None],
) -> UnifiedEvent:
    """Return a **new** enriched event (never mutates the input in place).

    * ``observables`` is set to every looked-up indicator.
    * A ``intel:malicious`` / ``intel:suspicious`` tag is added when any verdict
      warrants it, plus one ``intel:<provider>`` tag per flagging provider so
      the correlation stage can reason over intel without re-querying.
    * ``destination_endpoint.geo_country`` is filled from GeoIP.
    * Severity is escalated (never reduced) if intel says the event is malicious
      — a benign-looking connection to a known-bad IP should not stay LOW.
    """
    data = event.model_copy(deep=True)

    data.observables = sorted({v.observable for v in verdicts})

    tags = set(data.tags)
    worst = Disposition.UNKNOWN
    for verdict in verdicts:
        if verdict.disposition.weight > worst.weight:
            worst = verdict.disposition
        if verdict.disposition in (Disposition.MALICIOUS, Disposition.SUSPICIOUS):
            for provider in verdict.provider_names():
                tags.add(f"intel:{provider}")
    if worst is Disposition.MALICIOUS:
        tags.add("intel:malicious")
    elif worst is Disposition.SUSPICIOUS:
        tags.add("intel:suspicious")
    data.tags = sorted(tags)

    # GeoIP: annotate the destination (the "where did this talk to" question).
    dest = data.destination_endpoint
    if dest.ip and not dest.geo_country:
        country = geo_lookup(dest.ip)
        if country:
            dest.geo_country = country
            data.tags = sorted({*data.tags, f"geo:{country}"})

    if worst is Disposition.MALICIOUS and data.severity < Severity.HIGH:
        data.severity = Severity.HIGH

    return data
