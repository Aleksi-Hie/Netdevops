"""Human-friendly multi-error validator for the middleman generic device model."""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re
from typing import Any

from .loader import ProfileCatalog
from .paths import ensure_within_dir, resolve_asset_dir, validate_safe_identifier

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_VLAN_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]+$")


def _has_unsafe_cli_chars(value: str) -> bool:
    """Return True if value contains newlines, control chars, or interactive '?'."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "?" for ch in value)


def _check_port_key(port_id: Any) -> bool:
    if not isinstance(port_id, str):
        return False
    parts = port_id.split("/")
    return len(parts) == 3 and all(p.isdigit() and int(p) >= 1 for p in parts)


def _check_profile_wildcards(
    profile_name: str,
    params: dict[str, Any],
    catalog: ProfileCatalog,
    vlan_lookup: dict[str, dict[str, Any]],
    ctx: str,
    errors: list[str],
) -> None:
    try:
        validate_safe_identifier(profile_name, label="profile")
    except ValueError as exc:
        errors.append(f"{ctx}: {exc}")
        return

    if profile_name not in catalog.interface_profiles:
        errors.append(
            f"{ctx}: unknown interface profile '{profile_name}'. "
            f"Available: {sorted(catalog.interface_profiles.keys())}"
        )
        return

    raw = catalog.interface_profiles[profile_name]

    def _resolve_param(field_val: Any, default_required: bool) -> Any:
        if isinstance(field_val, str) and field_val.startswith("$"):
            optional = field_val.endswith("?")
            param_name = field_val[1:-1] if optional else field_val[1:]
            required = False if optional else default_required
            val = params.get(param_name)
            if val is None or val == "":
                if required:
                    errors.append(
                        f"{ctx}: profile '{profile_name}' requires parameter '{param_name}'"
                    )
                return None
            return val
        return field_val

    for single_key, req in (
        ("access_vlan", True),
        ("voice_vlan", False),
        ("native_vlan", False),
    ):
        if raw.get(single_key) is not None:
            v_lbl = _resolve_param(raw[single_key], req)
            if v_lbl is not None and v_lbl not in vlan_lookup:
                errors.append(
                    f"{ctx}: unknown VLAN label '{v_lbl}' for {single_key}. "
                    f"Available: {sorted(vlan_lookup.keys())}"
                )

    if raw.get("allowed_vlans") is not None:
        allowed = _resolve_param(raw["allowed_vlans"], False)
        if allowed is not None and allowed != "all":
            if not isinstance(allowed, list):
                errors.append(
                    f"{ctx}: 'allowed_vlans' must be a list of VLAN labels or 'all'"
                )
            else:
                for lbl in allowed:
                    if lbl not in vlan_lookup:
                        errors.append(
                            f"{ctx}: unknown VLAN label '{lbl}' in allowed_vlans. "
                            f"Available: {sorted(vlan_lookup.keys())}"
                        )

    for attr_key, kind in (
        ("stp", "stp_profiles"),
        ("poe", "poe_profiles"),
        ("dot1x", "dot1x_profiles"),
    ):
        lbl = raw.get(attr_key)
        if lbl is not None and lbl not in catalog.intermediary.get(kind, {}):
            errors.append(
                f"{ctx}: profile '{profile_name}' references unknown {kind} '{lbl}'"
            )


def validate_device_model(
    device_model: Any,
    catalog: ProfileCatalog,
    target_vendor: str | None = None,
    templates_dir: str | Path | None = None,
) -> list[str]:
    """Validate a generic device state YAML and collect all errors in one pass.

    Checks schema, label references, IPv4/gateway/VLAN bounds, unsafe CLI
    characters (newlines, control chars, '?'), and optional target snippets.
    """
    errors: list[str] = []
    if not isinstance(device_model, dict):
        return ["Device model root must be a YAML mapping"]

    # Optional target vendor snippet verification
    vendor_profiles_dir: Path | None = None
    if target_vendor is not None:
        try:
            validate_safe_identifier(target_vendor, label="target_vendor")
            tdir_root = resolve_asset_dir(templates_dir, "vendor_templates")
            tdir = ensure_within_dir(tdir_root / target_vendor, tdir_root, label="target vendor")
            if not (tdir / "vendor.yml").is_file():
                errors.append(
                    f"Unknown target vendor '{target_vendor}' (missing {tdir / 'vendor.yml'})"
                )
            else:
                vendor_profiles_dir = tdir / "profiles"
        except ValueError as exc:
            errors.append(str(exc))

    def _check_target_snippet(profile_name: str, ctx: str) -> None:
        if vendor_profiles_dir is not None:
            try:
                validate_safe_identifier(profile_name, label="profile")
                snippet = ensure_within_dir(
                    vendor_profiles_dir / f"{profile_name}.yml",
                    vendor_profiles_dir,
                    label="profile snippet",
                )
                if not snippet.is_file():
                    errors.append(
                        f"{ctx}: target vendor '{target_vendor}' has no snippet "
                        f"'profiles/{profile_name}.yml'"
                    )
            except ValueError as exc:
                errors.append(f"{ctx}: {exc}")

    # 1. GLOBAL
    raw_global = device_model.get("global")
    if not isinstance(raw_global, dict):
        errors.append("Missing or invalid 'global' mapping")
    else:
        hostname = raw_global.get("hostname")
        if not hostname or not isinstance(hostname, str):
            errors.append("global.hostname is required")
        elif _has_unsafe_cli_chars(hostname) or not _HOSTNAME_RE.match(hostname):
            errors.append(
                f"global.hostname {hostname!r} contains invalid or unsafe CLI characters"
            )
        gprof = raw_global.get("profile")
        if gprof and gprof not in catalog.global_profiles:
            errors.append(
                f"global.profile: unknown global profile '{gprof}'. "
                f"Available: {sorted(catalog.global_profiles.keys())}"
            )

    # 2. INTERMEDIARY
    raw_inter = device_model.get("intermediary")
    if not isinstance(raw_inter, dict):
        errors.append("Missing or invalid 'intermediary' mapping")
        raw_inter = {}

    vlan_lookup: dict[str, dict[str, Any]] = {
        lbl: dict(cfg) for lbl, cfg in catalog.intermediary.get("vlans", {}).items()
    }
    raw_vlans = raw_inter.get("vlans", {})
    if isinstance(raw_vlans, dict):
        for lbl, cfg in raw_vlans.items():
            if not isinstance(cfg, dict) or not isinstance(cfg.get("id"), int) or isinstance(cfg.get("id"), bool):
                errors.append(
                    f"intermediary.vlans.{lbl}: must be a mapping with an integer 'id'"
                )
                continue
            vid = cfg["id"]
            if not (1 <= vid <= 4094):
                errors.append(
                    f"intermediary.vlans.{lbl}: VLAN id {vid} out of 802.1Q range (1..4094)"
                )
            vname = cfg.get("name", "")
            if vname and (not isinstance(vname, str) or _has_unsafe_cli_chars(vname) or not _VLAN_NAME_RE.match(vname)):
                errors.append(
                    f"intermediary.vlans.{lbl}.name: contains invalid or unsafe CLI characters"
                )
            vlan_lookup[lbl] = dict(cfg)
    elif isinstance(raw_vlans, list):
        for lbl in raw_vlans:
            if lbl not in vlan_lookup:
                errors.append(f"intermediary.vlans: unknown catalog VLAN label '{lbl}'")
    else:
        errors.append("intermediary.vlans must be a mapping or list")

    # SVIs
    raw_svis = raw_inter.get("svis", {})
    if not isinstance(raw_svis, dict):
        errors.append("intermediary.svis must be a mapping")
    else:
        for svi_lbl, svi_cfg in raw_svis.items():
            if not isinstance(svi_cfg, dict):
                errors.append(f"intermediary.svis.{svi_lbl}: must be a mapping")
                continue
            v_lbl = svi_cfg.get("vlan")
            if v_lbl not in vlan_lookup:
                errors.append(
                    f"intermediary.svis.{svi_lbl}: unknown VLAN label '{v_lbl}'"
                )
            desc = svi_cfg.get("description", "")
            if desc and (not isinstance(desc, str) or _has_unsafe_cli_chars(desc)):
                errors.append(
                    f"intermediary.svis.{svi_lbl}.description: contains unsafe CLI characters (newline/control/'?')"
                )
            ipv4 = svi_cfg.get("ipv4")
            if ipv4 is not None:
                try:
                    ipaddress.IPv4Interface(str(ipv4))
                except ValueError:
                    errors.append(
                        f"intermediary.svis.{svi_lbl}.ipv4: invalid IPv4 CIDR {ipv4!r}"
                    )
            gw = svi_cfg.get("gateway")
            if gw is not None:
                try:
                    ipaddress.IPv4Address(str(gw))
                except ValueError:
                    errors.append(
                        f"intermediary.svis.{svi_lbl}.gateway: invalid IPv4 address {gw!r}"
                    )

    # LAGs
    raw_lags = raw_inter.get("lags", {})
    known_lags: set[str] = set()
    if not isinstance(raw_lags, dict):
        errors.append("intermediary.lags must be a mapping")
    else:
        lacp_bucket = catalog.intermediary.get("lacp_profiles", {})
        for lag_lbl, lag_cfg in raw_lags.items():
            known_lags.add(lag_lbl)
            ctx = f"intermediary.lags.{lag_lbl}"
            if not isinstance(lag_cfg, dict):
                errors.append(f"{ctx}: must be a mapping")
                continue
            if not isinstance(lag_cfg.get("id"), int) or isinstance(lag_cfg.get("id"), bool) or lag_cfg["id"] < 1:
                errors.append(f"{ctx}: positive integer 'id' is required")
            desc = lag_cfg.get("description", "")
            if desc and (not isinstance(desc, str) or _has_unsafe_cli_chars(desc)):
                errors.append(
                    f"{ctx}.description: contains unsafe CLI characters (newline/control/'?')"
                )
            lacp_lbl = lag_cfg.get("lacp")
            if lacp_lbl not in lacp_bucket:
                errors.append(
                    f"{ctx}: unknown lacp profile '{lacp_lbl}'. "
                    f"Available: {sorted(lacp_bucket.keys())}"
                )
            prof = lag_cfg.get("profile")
            if not prof:
                errors.append(
                    f"{ctx}: unresolved profile (null/missing) — assign a valid profile"
                )
            else:
                _check_profile_wildcards(prof, lag_cfg, catalog, vlan_lookup, ctx, errors)
                _check_target_snippet(prof, ctx)

    # 3. INTERFACES
    raw_ifaces = device_model.get("interface")
    if not isinstance(raw_ifaces, dict):
        errors.append("Missing or invalid 'interface' mapping")
    else:
        for port_id, iface_cfg in raw_ifaces.items():
            ctx = f"interface.{port_id}"
            if not _check_port_key(port_id):
                errors.append(
                    f"{ctx}: key must use 1-based 'stack/slot/port' format (e.g. '1/1/1')"
                )
            if not isinstance(iface_cfg, dict):
                errors.append(f"{ctx}: must be a mapping")
                continue

            desc = iface_cfg.get("description", "")
            if desc and (not isinstance(desc, str) or _has_unsafe_cli_chars(desc)):
                errors.append(
                    f"{ctx}.description: contains unsafe CLI characters (newline/control/'?')"
                )

            has_profile_key = "profile" in iface_cfg
            prof = iface_cfg.get("profile")
            lag_lbl = iface_cfg.get("lag")

            if prof is not None and lag_lbl is not None:
                errors.append(f"{ctx}: cannot specify both 'profile' and 'lag'")
                continue

            if lag_lbl is not None:
                if lag_lbl not in known_lags:
                    errors.append(
                        f"{ctx}: references unknown LAG '{lag_lbl}'. "
                        f"Available: {sorted(known_lags)}"
                    )
                _check_target_snippet("lag_member", ctx)
                continue

            if prof is None:
                if has_profile_key:
                    errors.append(
                        f"{ctx}: unresolved profile (null) — review unmatched lines and assign a valid profile"
                    )
                else:
                    errors.append(f"{ctx}: must specify either 'profile' or 'lag'")
                continue

            _check_profile_wildcards(prof, iface_cfg, catalog, vlan_lookup, ctx, errors)
            _check_target_snippet(prof, ctx)

    return errors
