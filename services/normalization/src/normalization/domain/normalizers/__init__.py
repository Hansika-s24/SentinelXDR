"""Concrete normalizers. Importing this package builds a ready registry."""

from ..base import NormalizerRegistry
from .suricata import SuricataNormalizer
from .sysmon import SysmonNormalizer
from .wazuh import WazuhNormalizer
from .zeek import ZeekConnNormalizer


def build_default_registry() -> NormalizerRegistry:
    """Factory wiring every known normalizer. Extend by adding one line."""
    registry = NormalizerRegistry()
    for normalizer in (
        SuricataNormalizer(),
        SysmonNormalizer(),
        ZeekConnNormalizer(),
        WazuhNormalizer(),
    ):
        registry.register(normalizer)
    return registry


__all__ = [
    "build_default_registry",
    "SuricataNormalizer",
    "SysmonNormalizer",
    "ZeekConnNormalizer",
    "WazuhNormalizer",
]
