"""Vendor parser package — importing registers all built-in vendor parsers."""

from . import aruba_cx, cisco_ios  # noqa: F401
from .base import (
    BaseVendorParser,
    ParsedInterface,
    ParsedLag,
    ParsedRawDevice,
    ParsedSvi,
    ParseResult,
    UnmatchedReportItem,
    get_parser,
    list_parsers,
    register_parser,
)

__all__ = [
    "BaseVendorParser",
    "ParsedInterface",
    "ParsedLag",
    "ParsedRawDevice",
    "ParsedSvi",
    "ParseResult",
    "UnmatchedReportItem",
    "get_parser",
    "list_parsers",
    "register_parser",
]
