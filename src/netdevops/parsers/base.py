"""Base vendor parser abstraction and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable

from ..loader import ProfileCatalog
from ..matcher import VendorRuleSet


@dataclass
class ParsedInterface:
    raw_name: str
    port_id: str  # 1-based "stack/slot/port"
    description: str = ""
    lag_id: int | None = None
    lacp_mode_raw: str | None = None
    lines: list[str] = field(default_factory=list)


@dataclass
class ParsedLag:
    lag_id: int
    raw_name: str
    description: str = ""
    lacp_mode_raw: str | None = None
    lines: list[str] = field(default_factory=list)


@dataclass
class ParsedSvi:
    vlan_id: int
    description: str = ""
    enabled: bool = True
    ipv4: str | None = None
    gateway: str | None = None


@dataclass
class ParsedRawDevice:
    hostname: str = "unknown"
    vlans: list[int] = field(default_factory=list)
    svis: list[ParsedSvi] = field(default_factory=list)
    lags: list[ParsedLag] = field(default_factory=list)
    interfaces: list[ParsedInterface] = field(default_factory=list)


@dataclass
class UnmatchedReportItem:
    target: str  # e.g. "1/1/2 (GigabitEthernet1/0/2)" or "LAG 1 (Port-channel1)"
    matched_profile: str | None
    unmatched_lines: list[str]


@dataclass
class ParseResult:
    device_model: dict[str, Any]
    unmatched: list[UnmatchedReportItem] = field(default_factory=list)
    unmapped_vlans: list[int] = field(default_factory=list)


_PARSER_REGISTRY: dict[str, type[BaseVendorParser]] = {}


def register_parser(vendor: str) -> Callable[[type[BaseVendorParser]], type[BaseVendorParser]]:
    """Register a vendor parser class under its vendor OS key."""

    def decorator(cls: type[BaseVendorParser]) -> type[BaseVendorParser]:
        cls.vendor = vendor
        _PARSER_REGISTRY[vendor] = cls
        return cls

    return decorator


def get_parser(vendor: str) -> BaseVendorParser:
    if vendor not in _PARSER_REGISTRY:
        raise KeyError(
            f"Unsupported vendor '{vendor}'. Available: {sorted(_PARSER_REGISTRY.keys())}"
        )
    return _PARSER_REGISTRY[vendor]()


def list_parsers() -> list[str]:
    return sorted(_PARSER_REGISTRY.keys())


class BaseVendorParser(ABC):
    """Abstract base class for vendor-specific running-config parsers."""

    vendor: str = ""

    @abstractmethod
    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        """Parse vendor-specific text into normalized raw structures."""

    def parse(
        self,
        config_text: str,
        rules: VendorRuleSet,
        catalog: ProfileCatalog,
    ) -> ParseResult:
        """Parse raw vendor config and map it to the generic 3-layer device model."""
        raw = self.parse_raw(config_text)
        unmatched: list[UnmatchedReportItem] = []
        unmapped_vlans: list[int] = []

        # 1. VLAN labels
        vlan_labels: list[str] = []
        for vid in raw.vlans:
            if vid in rules.vlan_mappings:
                lbl = rules.vlan_mappings[vid]
                if lbl not in vlan_labels:
                    vlan_labels.append(lbl)
            else:
                unmapped_vlans.append(vid)

        # 2. SVIs
        svis_out: dict[str, dict[str, Any]] = {}
        for svi in raw.svis:
            vlan_label = rules.vlan_mappings.get(svi.vlan_id)
            if not vlan_label:
                if svi.vlan_id not in unmapped_vlans:
                    unmapped_vlans.append(svi.vlan_id)
                continue
            svi_entry: dict[str, Any] = {
                "vlan": vlan_label,
                "description": svi.description,
                "enabled": svi.enabled,
                "ipv4": svi.ipv4,
            }
            if svi.gateway:
                svi_entry["gateway"] = svi.gateway
            svis_out[vlan_label] = svi_entry

        # Collect LACP mode hints from member interfaces (e.g. Cisco channel-group mode)
        member_lacp_by_lag: dict[int, str] = {}
        for iface in raw.interfaces:
            if iface.lag_id is not None and iface.lacp_mode_raw:
                member_lacp_by_lag.setdefault(iface.lag_id, iface.lacp_mode_raw)

        # 3. LAGs
        lags_out: dict[str, dict[str, Any]] = {}
        lag_id_to_label: dict[int, str] = {}
        for lag in raw.lags:
            lag_label = f"lag_{lag.lag_id}"
            lag_id_to_label[lag.lag_id] = lag_label

            lacp_raw = lag.lacp_mode_raw or member_lacp_by_lag.get(lag.lag_id, "active")
            lacp_label = rules.lacp_mappings.get(lacp_raw.lower(), "lacp_active")

            outcome = rules.match_lines(lag.lines)
            if outcome.unmatched_lines or outcome.profile is None:
                unmatched.append(
                    UnmatchedReportItem(
                        target=f"LAG {lag.lag_id} ({lag.raw_name})",
                        matched_profile=outcome.profile,
                        unmatched_lines=outcome.unmatched_lines,
                    )
                )

            lags_out[lag_label] = {
                "id": lag.lag_id,
                "description": lag.description,
                "lacp": lacp_label,
                "profile": outcome.profile,
            }

        # 4. Physical interfaces (1-based stack/slot/port -> profile or lag + description)
        interfaces_out: dict[str, dict[str, Any]] = {}
        for iface in raw.interfaces:
            if iface.lag_id is not None:
                lag_label = lag_id_to_label.get(iface.lag_id, f"lag_{iface.lag_id}")
                # Check if any unexpected lines remained on a LAG member
                outcome = rules.match_lines(iface.lines)
                if outcome.unmatched_lines:
                    unmatched.append(
                        UnmatchedReportItem(
                            target=f"{iface.port_id} ({iface.raw_name})",
                            matched_profile=f"lag:{lag_label}",
                            unmatched_lines=outcome.unmatched_lines,
                        )
                    )
                interfaces_out[iface.port_id] = {
                    "lag": lag_label,
                    "description": iface.description,
                }
            else:
                outcome = rules.match_lines(iface.lines)
                if outcome.unmatched_lines or outcome.profile is None:
                    unmatched.append(
                        UnmatchedReportItem(
                            target=f"{iface.port_id} ({iface.raw_name})",
                            matched_profile=outcome.profile,
                            unmatched_lines=outcome.unmatched_lines,
                        )
                    )
                interfaces_out[iface.port_id] = {
                    "profile": outcome.profile,
                    "description": iface.description,
                }

        device_model: dict[str, Any] = {
            "schema_version": "1.0",
            "global": {
                "hostname": raw.hostname,
                "profile": rules.default_global_profile,
            },
            "intermediary": {
                "vlans": vlan_labels,
                "svis": svis_out,
                "lags": lags_out,
            },
            "interface": interfaces_out,
        }

        return ParseResult(
            device_model=device_model,
            unmatched=unmatched,
            unmapped_vlans=unmapped_vlans,
        )
