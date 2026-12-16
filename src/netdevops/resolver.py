"""Resolve a label-based generic device state model into a full expanded configuration."""

from __future__ import annotations

from typing import Any

from .loader import ProfileCatalog


class ResolutionError(ValueError):
    """Raised when a device model references unknown labels or violates schema rules."""


def _resolve_interface_profile(
    profile_name: str, catalog: ProfileCatalog
) -> dict[str, Any]:
    """Expand an interface_profile by resolving all referenced intermediary labels."""
    try:
        raw = catalog.get_interface_profile(profile_name)
    except KeyError as exc:
        raise ResolutionError(str(exc)) from exc

    resolved: dict[str, Any] = {
        "profile_name": profile_name,
        "enabled": raw.get("enabled", True),
        "mode": raw.get("mode"),
    }

    if "access_vlan" in raw and raw["access_vlan"] is not None:
        vlan_label = raw["access_vlan"]
        vlan = catalog.get_intermediary("vlans", vlan_label)
        resolved["access_vlan"] = {"label": vlan_label, **vlan}

    if "voice_vlan" in raw and raw["voice_vlan"] is not None:
        vlan_label = raw["voice_vlan"]
        vlan = catalog.get_intermediary("vlans", vlan_label)
        resolved["voice_vlan"] = {"label": vlan_label, **vlan}

    if "native_vlan" in raw and raw["native_vlan"] is not None:
        vlan_label = raw["native_vlan"]
        vlan = catalog.get_intermediary("vlans", vlan_label)
        resolved["native_vlan"] = {"label": vlan_label, **vlan}

    if "allowed_vlans" in raw and raw["allowed_vlans"] is not None:
        resolved["allowed_vlans"] = [
            {"label": lbl, **catalog.get_intermediary("vlans", lbl)}
            for lbl in raw["allowed_vlans"]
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

    resolved_vlans: dict[str, dict[str, Any]] = {}
    for vlan_label in raw_inter.get("vlans", []):
        try:
            resolved_vlans[vlan_label] = dict(
                catalog.get_intermediary("vlans", vlan_label)
            )
        except KeyError as exc:
            raise ResolutionError(str(exc)) from exc

    resolved_svis: dict[str, dict[str, Any]] = {}
    for svi_label, svi_cfg in raw_inter.get("svis", {}).items():
        vlan_label = svi_cfg.get("vlan")
        try:
            vlan = catalog.get_intermediary("vlans", vlan_label)
        except KeyError as exc:
            raise ResolutionError(f"SVI '{svi_label}': {exc}") from exc
        resolved_svis[svi_label] = {
            "vlan": {"label": vlan_label, **vlan},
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
            "config": _resolve_interface_profile(profile_label, catalog),
        }

    # 3. INTERFACE LAYER
    resolved_interfaces: dict[str, dict[str, Any]] = {}
    for port_id, iface_cfg in device_model.get("interface", {}).items():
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
                "config": _resolve_interface_profile(profile_label, catalog),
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
