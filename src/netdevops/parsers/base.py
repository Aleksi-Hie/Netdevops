"""Base vendor parser abstraction and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import re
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
    vlans: dict[int, str] = field(default_factory=dict)  # vlan_id -> name/description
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


def register_parser(
    vendor: str,
) -> Callable[[type[BaseVendorParser]], type[BaseVendorParser]]:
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


def _slugify_vlan_name(name: str, vid: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    return slug if slug else f"vlan_{vid}"


def _expand_vlan_list(raw_spec: str) -> list[int] | str:
    """Expand '10,20,30-32' into [10, 20, 30, 31, 32], or pass through 'all'."""
    spec = raw_spec.strip().lower()
    if spec == "all":
        return "all"
    ids: list[int] = []
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            if start_s.isdigit() and end_s.isdigit():
                ids.extend(range(int(start_s), int(end_s) + 1))
        elif token.isdigit():
            ids.append(int(token))
    return ids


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

        # 1. Auto-discover VLANs (ID + name) directly from the device config
        vlans_out: dict[str, dict[str, Any]] = {}
        vid_to_label: dict[int, str] = {}

        def _ensure_vlan(vid: int, name: str = "") -> str:
            if vid in vid_to_label:
                return vid_to_label[vid]
            if vid in rules.vlan_mappings:
                label = rules.vlan_mappings[vid]
            else:
                base = _slugify_vlan_name(name, vid)
                label = base if base not in vlans_out else f"{base}_{vid}"
            vid_to_label[vid] = label
            vlans_out[label] = {
                "id": vid,
                "name": name or f"VLAN_{vid}",
            }
            return label

        for vid, vname in sorted(raw.vlans.items()):
            _ensure_vlan(vid, vname)

        def _convert_captures(captures: dict[str, str]) -> dict[str, Any]:
            """Convert captured VLAN IDs/lists into discovered VLAN labels."""
            params: dict[str, Any] = {}
            for key, value in captures.items():
                if key in {"vlan", "access_vlan", "native_vlan", "voice_vlan"}:
                    if value.isdigit():
                        params[key] = _ensure_vlan(int(value))
                    else:
                        params[key] = value
                elif key == "allowed_vlans":
                    expanded = _expand_vlan_list(value)
                    if expanded == "all":
                        params[key] = "all"
                    else:
                        params[key] = [_ensure_vlan(vid) for vid in expanded]
                else:
                    params[key] = value
            return params

        # 2. SVIs
        svis_out: dict[str, dict[str, Any]] = {}
        for svi in raw.svis:
            vlan_label = _ensure_vlan(svi.vlan_id)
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

            lag_entry: dict[str, Any] = {
                "id": lag.lag_id,
                "description": lag.description,
                "lacp": lacp_label,
                "profile": outcome.profile,
            }
            lag_entry.update(_convert_captures(outcome.captures))
            lags_out[lag_label] = lag_entry

        # 4. Physical interfaces (1-based stack/slot/port -> profile/lag + description + wildcards)
        interfaces_out: dict[str, dict[str, Any]] = {}
        for iface in raw.interfaces:
            if iface.lag_id is not None:
                lag_label = lag_id_to_label.get(iface.lag_id, f"lag_{iface.lag_id}")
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
                iface_entry: dict[str, Any] = {
                    "profile": outcome.profile,
                    "description": iface.description,
                }
                iface_entry.update(_convert_captures(outcome.captures))
                interfaces_out[iface.port_id] = iface_entry

        device_model: dict[str, Any] = {
            "schema_version": "1.0",
            "global": {
                "hostname": raw.hostname,
                "profile": rules.default_global_profile,
            },
            "intermediary": {
                "vlans": vlans_out,
                "svis": svis_out,
                "lags": lags_out,
            },
            "interface": interfaces_out,
        }

        return ParseResult(
            device_model=device_model,
            unmatched=unmatched,
            unmapped_vlans=[],
        )
