"""User-defined rule matcher that maps vendor interface lines to generic_config profiles."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .loader import ProfileCatalog


@dataclass
class ProfileMatchRule:
    profile: str
    match_all: list[re.Pattern[str]]
    match_any: list[re.Pattern[str]]
    consume: list[re.Pattern[str]]


@dataclass
class MatchOutcome:
    profile: str | None
    unmatched_lines: list[str] = field(default_factory=list)


@dataclass
class VendorRuleSet:
    vendor: str
    default_global_profile: str
    vlan_mappings: dict[int, str]
    lacp_mappings: dict[str, str]
    ignore_lines: list[re.Pattern[str]]
    interface_profile_rules: list[ProfileMatchRule]

    def match_lines(self, raw_lines: list[str]) -> MatchOutcome:
        """Match raw vendor interface lines against user-defined profile rules.

        Returns the matched profile label (or None) and any lines that were not
        consumed by the matched rule or vendor ignore_lines.
        """
        cleaned = [
            line.strip()
            for line in raw_lines
            if line.strip() and not any(p.search(line.strip()) for p in self.ignore_lines)
        ]

        for rule in self.interface_profile_rules:
            all_ok = all(
                any(pat.search(line) for line in cleaned) for pat in rule.match_all
            )
            any_ok = (
                True
                if not rule.match_any
                else any(
                    any(pat.search(line) for line in cleaned)
                    for pat in rule.match_any
                )
            )
            if all_ok and any_ok:
                consumable = rule.match_all + rule.match_any + rule.consume
                unmatched = [
                    line
                    for line in cleaned
                    if not any(pat.search(line) for pat in consumable)
                ]
                return MatchOutcome(profile=rule.profile, unmatched_lines=unmatched)

        return MatchOutcome(profile=None, unmatched_lines=cleaned)


def load_vendor_rules(
    rules_path: str | Path, catalog: ProfileCatalog | None = None
) -> VendorRuleSet:
    """Load a parser_rules/<vendor>.yml file and optionally validate labels against catalog."""
    path = Path(rules_path)
    with path.open("r", encoding="utf-8") as fh:
        data: dict[str, Any] = yaml.safe_load(fh)

    vlan_mappings = {int(k): str(v) for k, v in data.get("vlan_mappings", {}).items()}
    lacp_mappings = {str(k): str(v) for k, v in data.get("lacp_mappings", {}).items()}
    ignore_lines = [
        re.compile(pat, re.IGNORECASE) for pat in data.get("ignore_lines", [])
    ]

    rules: list[ProfileMatchRule] = []
    for entry in data.get("interface_profile_rules", []):
        profile_name = str(entry["profile"])
        if catalog is not None:
            catalog.get_interface_profile(profile_name)
        rules.append(
            ProfileMatchRule(
                profile=profile_name,
                match_all=[
                    re.compile(p, re.IGNORECASE) for p in entry.get("match_all", [])
                ],
                match_any=[
                    re.compile(p, re.IGNORECASE) for p in entry.get("match_any", [])
                ],
                consume=[
                    re.compile(p, re.IGNORECASE) for p in entry.get("consume", [])
                ],
            )
        )

    if catalog is not None:
        for vlan_label in vlan_mappings.values():
            catalog.get_intermediary("vlans", vlan_label)
        for lacp_label in lacp_mappings.values():
            catalog.get_intermediary("lacp_profiles", lacp_label)

    return VendorRuleSet(
        vendor=str(data["vendor"]),
        default_global_profile=str(data.get("default_global_profile", "access_switch")),
        vlan_mappings=vlan_mappings,
        lacp_mappings=lacp_mappings,
        ignore_lines=ignore_lines,
        interface_profile_rules=rules,
    )
