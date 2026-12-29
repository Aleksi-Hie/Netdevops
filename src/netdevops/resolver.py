"""Resolve a label-based generic device state model into a full expanded configuration."""

from __future__ import annotations

from typing import Any

from .loader import ProfileCatalog


class ResolutionError(ValueError):
    """Raised when a device model references unknown labels or violates schema rules."""


def _port_sort_key(port_id: str) -> tuple[int, int, int] | tuple[int, str]:
    parts = port_id.split("/")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        return (int(parts[0]), int(parts[1]), int(parts[2]))
    return (999999, port_id)


def _lookup_vlan(
    vlan_label: str, vlan_lookup: dict[str, dict[str, Any]], context: str
) -> dict[str, Any]:
    if vlan_label not in vlan_lookup:
        raise ResolutionError(
            f"{context}: unknown VLAN label '{vlan_label}'. "
            f"Available: {sorted(vlan_lookup.keys())}"
        )
    return {"label": vlan_label, **vlan_lookup[vlan_label]}


def _substitute_wildcard(
    value: Any,
    params: dict[str, Any],
    context: str,
    required: bool = True,
) -> Any:
    """Substitute '$param' (required) or '$param?' (optional) from params."""
    if isinstance(value, str) and value.startswith("$"):
        is_optional = value.endswith("?")
        param_name = value[1:-1] if is_optional else value[1:]
        is_required = False if is_optional else required
        if param_name not in params or params[param_name] is None or params[param_name] == "":
            if is_required:
                raise ResolutionError(
                    f"{context}: profile requires wildcard parameter '{param_name}'"
                )
            return None
        return params[param_name]
    return value


def _resolve_interface_profile(
    profile_name: str,
    catalog: ProfileCatalog,
    vlan_lookup: dict[str, dict[str, Any]],
    params: dict[str, Any] | None = None,
    context: str = "",
) -> dict[str, Any]:
    """Expand an interface_profile by resolving intermediary labels and $wildcards."""
    params = params or {}
    ctx = context or f"profile '{profile_name}'"

    try:
        raw = catalog.get_interface_profile(profile_name)
    except KeyError as exc:
        raise ResolutionError(f"{ctx}: {exc}") from exc

    resolved: dict[str, Any] = {
        "profile_name": profile_name,
        "enabled": raw.get("enabled", True),
        "mode": raw.get("mode"),
    }

    if "access_vlan" in raw and raw["access_vlan"] is not None:
        vlan_label = _substitute_wildcard(
            raw["access_vlan"], params, ctx, required=True
        )
        if vlan_label is not None:
            resolved["access_vlan"] = _lookup_vlan(vlan_label, vlan_lookup, ctx)

    if "voice_vlan" in raw and raw["voice_vlan"] is not None:
        vlan_label = _substitute_wildcard(
            raw["voice_vlan"], params, ctx, required=False
        )
        if vlan_label is not None:
            resolved["voice_vlan"] = _lookup_vlan(vlan_label, vlan_lookup, ctx)

    if "native_vlan" in raw and raw["native_vlan"] is not None:
        vlan_label = _substitute_wildcard(
            raw["native_vlan"], params, ctx, required=False
        )
        if vlan_label is not None:
            resolved["native_vlan"] = _lookup_vlan(vlan_label, vlan_lookup, ctx)

    if "allowed_vlans" in raw and raw["allowed_vlans"] is not None:
        allowed = _substitute_wildcard(
            raw["allowed_vlans"], params, ctx, required=False
        )
        if allowed == "all":
            resolved["allowed_vlans"] = "all"
        elif isinstance(allowed, list):
            resolved["allowed_vlans"] = [
                _lookup_vlan(lbl, vlan_lookup, ctx) for lbl in allowed
            ]

    if "stp" in raw and raw["stp"] is not None:
        stp_label = raw["stp"]
        resolved["stp"] = {
            "label": stp_label,
            **catalog.get_intermediary("stp_profiles", stp_label),
        }

    if "poe" in raw and raw["poe"] is not None:
        poe_label = raw["poe"]
        resolved["poe"] = {
            "label": poe_label,
            **catalog.get_intermediary("poe_profiles", poe_label),
        }

    if "dot1x" in raw and raw["dot1x"] is not None:
        dot1x_label = raw["dot1x"]
        resolved["dot1x"] = {
            "label": dot1x_label,
            **catalog.get_intermediary("dot1x_profiles", dot1x_label),
        }

    return resolved


def resolve_device_config(
    device_model: dict[str, Any], catalog: ProfileCatalog
) -> dict[str, Any]:
    """Convert a label-based device state YAML into a fully expanded generic config.

    Preserves the 3-layer build order: global -> intermediary -> interface.
    Supports both catalog-defined VLAN lists and config-discovered VLAN dicts,
    as well as required ($param) and optional ($param?) wildcard parameters.
    """
    # 1. GLOBAL LAYER
    raw_global = device_model.get("global", {})
    global_profile_name = raw_global.get("profile")
    resolved_global: dict[str, Any] = {
        "hostname": raw_global.get("hostname"),
    }
    if global_profile_name:
        try:
            global_cfg = catalog.get_global_profile(global_profile_name)
        except KeyError as exc:
            raise ResolutionError(str(exc)) from exc
        resolved_global["profile"] = global_profile_name
        resolved_global.update(global_cfg)

    # 2. INTERMEDIARY LAYER
    raw_inter = device_model.get("intermediary", {})

    vlan_lookup: dict[str, dict[str, Any]] = {
        lbl: dict(cfg) for lbl, cfg in catalog.intermediary.get("vlans", {}).items()
    }

    raw_vlans = raw_inter.get("vlans", {})
    resolved_vlans: dict[str, dict[str, Any]] = {}
    if isinstance(raw_vlans, dict):
        for vlan_label, vlan_cfg in raw_vlans.items():
            resolved_vlans[vlan_label] = dict(vlan_cfg)
            vlan_lookup[vlan_label] = dict(vlan_cfg)
    elif isinstance(raw_vlans, list):
        for vlan_label in raw_vlans:
            try:
                resolved_vlans[vlan_label] = dict(
                    catalog.get_intermediary("vlans", vlan_label)
                )
            except KeyError as exc:
                raise ResolutionError(str(exc)) from exc

    resolved_svis: dict[str, dict[str, Any]] = {}
    for svi_label, svi_cfg in raw_inter.get("svis", {}).items():
        vlan_label = svi_cfg.get("vlan")
        vlan = _lookup_vlan(vlan_label, vlan_lookup, f"SVI '{svi_label}'")
        resolved_svis[svi_label] = {
            "vlan": vlan,
            "description": svi_cfg.get("description", ""),
            "enabled": svi_cfg.get("enabled", True),
            "ipv4": svi_cfg.get("ipv4"),
            "gateway": svi_cfg.get("gateway"),
        }

    resolved_lags: dict[str, dict[str, Any]] = {}
    for lag_label, lag_cfg in raw_inter.get("lags", {}).items():
        lacp_label = lag_cfg.get("lacp")
        profile_label = lag_cfg.get("profile")
        try:
            lacp = catalog.get_intermediary("lacp_profiles", lacp_label)
        except KeyError as exc:
            raise ResolutionError(f"LAG '{lag_label}': {exc}") from exc
        resolved_lags[lag_label] = {
            "id": lag_cfg.get("id"),
            "description": lag_cfg.get("description", ""),
            "lacp": {"label": lacp_label, **lacp},
            "config": _resolve_interface_profile(
                profile_label,
                catalog,
                vlan_lookup,
                params=lag_cfg,
                context=f"LAG '{lag_label}'",
            ),
        }

    # 3. INTERFACE LAYER (sorted numerically by stack/slot/port)
    resolved_interfaces: dict[str, dict[str, Any]] = {}
    raw_ifaces = device_model.get("interface", {})
    for port_id in sorted(raw_ifaces.keys(), key=_port_sort_key):
        iface_cfg = raw_ifaces[port_id]
        has_profile = "profile" in iface_cfg and iface_cfg["profile"] is not None
        has_lag = "lag" in iface_cfg and iface_cfg["lag"] is not None

        if has_profile and has_lag:
            raise ResolutionError(
                f"Interface '{port_id}' cannot specify both 'profile' and 'lag'"
            )
        if not has_profile and not has_lag:
            raise ResolutionError(
                f"Interface '{port_id}' must specify either 'profile' or 'lag'"
            )

        parts = port_id.split("/")
        if len(parts) != 3 or not all(p.isdigit() and int(p) >= 1 for p in parts):
            raise ResolutionError(
                f"Interface '{port_id}' must use 1-based 'stack/slot/port' format"
            )
        coords = {
            "stack": int(parts[0]),
            "slot": int(parts[1]),
            "port": int(parts[2]),
        }

        if has_lag:
            lag_label = iface_cfg["lag"]
            if lag_label not in resolved_lags:
                raise ResolutionError(
                    f"Interface '{port_id}' references unknown LAG '{lag_label}'"
                )
            resolved_interfaces[port_id] = {
                "port": coords,
                "description": iface_cfg.get("description", ""),
                "type": "lag_member",
                "lag": {
                    "label": lag_label,
                    "id": resolved_lags[lag_label]["id"],
                    "lacp": resolved_lags[lag_label]["lacp"],
                },
            }
        else:
            profile_label = iface_cfg["profile"]
            resolved_interfaces[port_id] = {
                "port": coords,
                "description": iface_cfg.get("description", ""),
                "type": "port",
                "config": _resolve_interface_profile(
                    profile_label,
                    catalog,
                    vlan_lookup,
                    params=iface_cfg,
                    context=f"Interface '{port_id}'",
                ),
            }

    return {
        "schema_version": device_model.get("schema_version", "1.0"),
        "global": resolved_global,
        "intermediary": {
            "vlans": resolved_vlans,
            "svis": resolved_svis,
            "lags": resolved_lags,
        },
        "interface": resolved_interfaces,
    }
