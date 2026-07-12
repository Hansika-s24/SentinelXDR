"""Lightweight IOC extraction shared by normalizers and the enrichment service.

These are deliberately conservative regexes: the goal is to surface candidate
observables for enrichment (VirusTotal, AbuseIPDB, etc.), not to be a perfect
parser. False positives are cheap here because enrichment validates them.
"""

from __future__ import annotations

import ipaddress
import re

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
    re.IGNORECASE,
)
_HASH_RES = {
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.IGNORECASE),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE),
}


def is_public_ip(value: str) -> bool:
    """True if ``value`` is a routable, non-private IPv4/IPv6 address."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)


def extract_ips(text: str, public_only: bool = True) -> list[str]:
    found = {m for m in _IPV4_RE.findall(text) if _valid_ipv4(m)}
    if public_only:
        found = {ip for ip in found if is_public_ip(ip)}
    return sorted(found)


def extract_hashes(text: str) -> dict[str, list[str]]:
    """Return {algo: [values]}. Note: a sha256 also matches nothing shorter,
    but an md5 substring will not be picked up inside a sha256 due to \\b."""
    return {
        algo: sorted({m.lower() for m in regex.findall(text)})
        for algo, regex in _HASH_RES.items()
        if regex.findall(text)
    }


def extract_domains(text: str) -> list[str]:
    candidates = {m.lower().rstrip(".") for m in _DOMAIN_RE.findall(text)}
    # Drop anything that is actually an IP (regex overlap) or single-label.
    return sorted(
        d for d in candidates if not _valid_ipv4(d) and d.count(".") >= 1
    )


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False
