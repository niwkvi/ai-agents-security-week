"""Compatibility re-exports for the shared normalization implementation."""

from common.normalization import (
    SUSPICIOUS_CONTROLS,
    NormalizedText,
    normalize_text,
)

__all__ = ["NormalizedText", "SUSPICIOUS_CONTROLS", "normalize_text"]
