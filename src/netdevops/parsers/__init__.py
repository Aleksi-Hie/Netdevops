"""Vendor parser package — importing registers all built-in vendor parsers."""

from . import (  # noqa: F401
    alcatel_aos,
    arista_eos,
    aruba_cx,
    aruba_procurve,
    cisco_ios,
    dell_os6,
    extreme_exos,
    juniper_junos,
)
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
