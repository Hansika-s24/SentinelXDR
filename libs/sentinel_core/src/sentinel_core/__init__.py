"""sentinel_core — shared domain models and configuration for SentinelXDR."""

from .config import CoreSettings
from .schema import UnifiedEvent

__all__ = ["CoreSettings", "UnifiedEvent"]
__version__ = "0.1.0"
