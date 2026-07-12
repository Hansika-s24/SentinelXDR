"""Pull the observables worth enriching out of a UnifiedEvent.

Pure, no I/O. Combines *structured* fields (endpoint IPs, process/file hashes,
endpoint domains) with a light *text* sweep of the message and raw record using
the shared ``sentinel_core.observables`` regexes. Structured fields are trusted;
text-swept ones catch indicators normalizers didn't map into a field yet.

Deduplicated and typed so the caller knows which intel endpoint to hit.
"""

from __future__ import annotations

import json
import re

from sentinel_core.observables import (
    extract_domains,
    extract_hashes,
    extract_ips,
    is_public_ip,
)
from sentinel_core.schema import ObservableType, UnifiedEvent

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def extract_observables(event: UnifiedEvent) -> list[tuple[str, ObservableType]]:
    """Return unique ``(value, type)`` pairs, structured sources first."""
    seen: set[tuple[str, ObservableType]] = set()
    ordered: list[tuple[str, ObservableType]] = []

    def add(value: str | None, otype: ObservableType) -> None:
        if not value:
            return
        key = (value.lower(), otype)
        if key not in seen:
            seen.add(key)
            ordered.append((value, otype))

    # --- structured fields (high confidence) ----------------------------
    for endpoint in (event.source_endpoint, event.destination_endpoint):
        if endpoint.ip and is_public_ip(endpoint.ip):
            add(endpoint.ip, ObservableType.IP)
        add(endpoint.domain, ObservableType.DOMAIN)
    if event.host.ip and is_public_ip(event.host.ip):
        add(event.host.ip, ObservableType.IP)

    for hashes in (event.process.hashes, event.file.hashes):
        for value in hashes.values():
            add(value, ObservableType.HASH)

    # --- text sweep of message + raw (catch-all) ------------------------
    blob = " ".join(
        part for part in (event.message, json.dumps(event.raw, default=str)) if part
    )
    for ip in extract_ips(blob, public_only=True):
        add(ip, ObservableType.IP)
    for values in extract_hashes(blob).values():
        for value in values:
            add(value, ObservableType.HASH)
    for domain in extract_domains(blob):
        add(domain, ObservableType.DOMAIN)
    for cve in _CVE_RE.findall(blob):
        add(cve.upper(), ObservableType.CVE)

    return ordered
