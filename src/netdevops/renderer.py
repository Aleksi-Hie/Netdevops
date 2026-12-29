"""Render a generic device model into a vendor-specific switch configuration.

Uses plug-and-play YAML snippet templates from vendor_templates/<vendor>/
and swaps each generic profile with its matching vendor snippet in strict
3-layer order: global -> intermediary (vlans, svis, lags) -> interface.

Supports layer-selective rendering, safe flat placeholder substitution,
control-character rejection, and outputs both CLI command lists and text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import re
from typing import Any

import yaml

from .loader import ProfileCatalog
from .paths import ensure_within_dir, resolve_asset_dir, validate_safe_identifier
from .resolver import resolve_device_config

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


class RenderError(ValueError):
    """Raised when a target vendor template, profile snippet, or value is invalid."""


@dataclass
class RenderedConfig:
    """Structured output of rendering a generic device model to a target vendor."""

    target_vendor: str
    commands: list[str] = field(default_factory=list)
    commands_by_section: dict[str, list[str]] = field(default_factory=dict)
    config_text: str = ""
    resolved_model: dict[str, Any] = field(default_factory=dict)


def list_target_vendors(
    templates_dir: str | Path | None = None,
    project_dir: str | Path | None = None,
) -> list[str]:
    """List all target vendors available under vendor_templates/."""
    root = resolve_asset_dir(templates_dir, "vendor_templates", project_dir)
    if not root.exists():
        return []
    return sorted(
        p.name for p in root.iterdir() if p.is_dir() and (p / "vendor.yml").is_file()
    )


def _assert_safe_cli_value(key: str, value: Any) -> str:
    """Reject newlines, control characters, and '?' in rendered CLI values."""
    text = str(value)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "?" for ch in text):
        raise RenderError(
            f"Unsafe CLI character (newline, control char, or '?') in field '{key}': {text!r}"
        )
    return text


def _render_lines(template_lines: list[str], context: dict[str, Any]) -> list[str]:
    """Render template lines using safe flat {key} substitution (no str.format traversal).

    Automatically omits any line whose placeholder value is None or empty string.
    """
    rendered: list[str] = []
    for line in template_lines:
        fields = _PLACEHOLDER_RE.findall(line)
        skip = False
        safe_values: dict[str, str] = {}
        for fname in fields:
            val = context.get(fname)
            if val is None or val == "":
                skip = True
                break
            safe_values[fname] = _assert_safe_cli_value(fname, val)
        if not skip:
            out_line = _PLACEHOLDER_RE.sub(
                lambda m: safe_values[m.group(1)], line
            )
            rendered.append(out_line)
    return rendered


def _format_port_name(coords: dict[str, int], port_fmt_cfg: dict[str, Any]) -> str:
    """Format 1-based {stack, slot, port} coordinates using vendor port_format rules."""
    stack = coords["stack"]
    slot = coords["slot"]
    port = coords["port"]
    slots_map = port_fmt_cfg.get("slots", {})
    fmt = slots_map.get(slot) or slots_map.get(str(slot)) or port_fmt_cfg["default"]
    ctx = {
        "stack": stack,
        "stack_zero": stack - 1,
        "slot": slot,
        "slot_zero": slot - 1,
        "port": port,
        "port_zero": port - 1,
    }
    return _PLACEHOLDER_RE.sub(lambda m: str(ctx[m.group(1)]), fmt)


def _load_profile_snippet(vendor_dir: Path, profile_name: str) -> list[str]:
    try:
        validate_safe_identifier(profile_name, label="profile")
    except ValueError as exc:
        raise RenderError(str(exc)) from exc

    profiles_dir = vendor_dir / "profiles"
    try:
        snippet_path = ensure_within_dir(
            profiles_dir / f"{profile_name}.yml",
            profiles_dir,
            label="profile snippet",
        )
    except ValueError as exc:
        raise RenderError(str(exc)) from exc

    if not snippet_path.is_file():
        available = sorted(p.stem for p in profiles_dir.glob("*.yml"))
        raise RenderError(
            f"No snippet '{snippet_path.name}' in {profiles_dir}. "
            f"Available profile snippets: {available}"
        )
    data = yaml.safe_load(snippet_path.read_text(encoding="utf-8")) or {}
    return list(data.get("lines", []))


def _build_profile_context(
    cfg: dict[str, Any], description: str = ""
) -> dict[str, Any]:
    """Extract flat template variables from a resolved interface/LAG profile config."""
    ctx: dict[str, Any] = {
        "description": description,
        "profile_name": cfg.get("profile_name", ""),
        "mode": cfg.get("mode", ""),
        "access_vlan_id": None,
        "access_vlan_name": None,
        "voice_vlan_id": None,
        "native_vlan_id": None,
        "allowed_vlan_ids": None,
    }

    if "access_vlan" in cfg and cfg["access_vlan"]:
        ctx["access_vlan_id"] = cfg["access_vlan"]["id"]
        ctx["access_vlan_name"] = cfg["access_vlan"].get("name", "")

    if "voice_vlan" in cfg and cfg["voice_vlan"]:
        ctx["voice_vlan_id"] = cfg["voice_vlan"]["id"]

    if "native_vlan" in cfg and cfg["native_vlan"]:
        ctx["native_vlan_id"] = cfg["native_vlan"]["id"]

    if "allowed_vlans" in cfg and cfg["allowed_vlans"] is not None:
        if cfg["allowed_vlans"] == "all":
            ctx["allowed_vlan_ids"] = "all"
        elif isinstance(cfg["allowed_vlans"], list):
            ctx["allowed_vlan_ids"] = ",".join(
                str(v["id"]) for v in cfg["allowed_vlans"]
            )

    return ctx


def render_device_sections(
    device_model: dict[str, Any],
    target_vendor: str,
    catalog: ProfileCatalog,
    templates_dir: str | Path | None = None,
    project_dir: str | Path | None = None,
    *,
    include_global: bool = True,
    include_vlans: bool = True,
    include_svis: bool = True,
    include_lags: bool = True,
    include_interfaces: bool = True,
) -> RenderedConfig:
    """Render a generic device model into per-section command lists and full text.

    Set include_global=False / include_svis=False when integrating into an existing
    Ansible playbook that already pushes global/management configuration.
    """
    try:
        validate_safe_identifier(target_vendor, label="target_vendor")
        tdir_root = resolve_asset_dir(templates_dir, "vendor_templates", project_dir)
        vendor_dir = ensure_within_dir(
            tdir_root / target_vendor, tdir_root, label="target vendor"
        )
    except ValueError as exc:
        raise RenderError(str(exc)) from exc

    vendor_yml = vendor_dir / "vendor.yml"
    if not vendor_yml.is_file():
        raise RenderError(
            f"Unknown target vendor '{target_vendor}'. "
            f"Available: {list_target_vendors(tdir_root)}"
        )

    vcfg: dict[str, Any] = yaml.safe_load(vendor_yml.read_text(encoding="utf-8"))
    resolved = resolve_device_config(device_model, catalog)
    sep = vcfg.get("block_separator", "!")
    lacp_map: dict[str, str] = vcfg.get("lacp_mode_map", {})

    commands_by_section: dict[str, list[str]] = {
        "global": [],
        "vlans": [],
        "svis": [],
        "lags": [],
        "interfaces": [],
    }
    output_blocks: list[str] = []

    # 1. GLOBAL LAYER
    if include_global:
        svis = resolved["intermediary"]["svis"]
        gateway = next(
            (s.get("gateway") for s in svis.values() if s.get("gateway")), None
        )
        global_ctx = {
            "hostname": resolved["global"].get("hostname", ""),
            "role": resolved["global"].get("role", ""),
            "gateway": gateway,
        }
        global_lines = _render_lines(
            vcfg.get("global", {}).get("lines", []), global_ctx
        )
        if global_lines:
            commands_by_section["global"].extend(global_lines)
            output_blocks.append("\n".join(global_lines))

    # 2. INTERMEDIARY LAYER — VLANs
    if include_vlans:
        vlan_tpl = vcfg.get("vlan", {})
        vlan_blocks: list[str] = []
        for _lbl, vlan in sorted(
            resolved["intermediary"]["vlans"].items(), key=lambda kv: kv[1]["id"]
        ):
            vctx = {"id": vlan["id"], "name": vlan.get("name", "")}
            lines = _render_lines([vlan_tpl["header"]], vctx) + _render_lines(
                vlan_tpl.get("lines", []), vctx
            )
            commands_by_section["vlans"].extend(lines)
            vlan_blocks.append("\n".join(lines))
        if vlan_blocks:
            output_blocks.append("\n".join(vlan_blocks))

    # 2. INTERMEDIARY LAYER — SVIs
    if include_svis:
        svi_tpl = vcfg.get("svi", {})
        for _lbl, svi in resolved["intermediary"]["svis"].items():
            ipv4_str = svi.get("ipv4")
            ipv4_ip, ipv4_mask = None, None
            if ipv4_str:
                iface_ip = ipaddress.IPv4Interface(ipv4_str)
                ipv4_ip = str(iface_ip.ip)
                ipv4_mask = str(iface_ip.netmask)
            sctx = {
                "vlan_id": svi["vlan"]["id"],
                "description": svi.get("description", ""),
                "ipv4": ipv4_str,
                "ipv4_ip": ipv4_ip,
                "ipv4_mask": ipv4_mask,
            }
            lines = _render_lines([svi_tpl["header"]], sctx) + _render_lines(
                svi_tpl.get("lines", []), sctx
            )
            commands_by_section["svis"].extend(lines)
            output_blocks.append("\n".join(lines))

    # 2. INTERMEDIARY LAYER — LAGs
    if include_lags:
        lag_tpl = vcfg.get("lag", {})
        for _lbl, lag in resolved["intermediary"]["lags"].items():
            raw_lacp = lag["lacp"]["mode"]
            lacp_mode = lacp_map.get(raw_lacp, raw_lacp)
            lctx = _build_profile_context(
                lag["config"], description=lag.get("description", "")
            )
            lctx["id"] = lag["id"]
            lctx["lacp_mode"] = lacp_mode

            profile_lines = _load_profile_snippet(
                vendor_dir, lag["config"]["profile_name"]
            )
            lines = (
                _render_lines([lag_tpl["header"]], lctx)
                + _render_lines(profile_lines, lctx)
                + _render_lines(lag_tpl.get("extra_lines", []), lctx)
            )
            commands_by_section["lags"].extend(lines)
            output_blocks.append("\n".join(lines))

    # 3. INTERFACE LAYER
    if include_interfaces:
        iface_tpl = vcfg.get("interface", {})
        port_fmt_cfg = vcfg["port_format"]
        for _pid, iface in resolved["interface"].items():
            port_name = _format_port_name(iface["port"], port_fmt_cfg)
            if iface["type"] == "lag_member":
                raw_lacp = iface["lag"]["lacp"]["mode"]
                ictx = {
                    "port_name": port_name,
                    "description": iface.get("description", ""),
                    "lag_id": iface["lag"]["id"],
                    "lacp_mode": lacp_map.get(raw_lacp, raw_lacp),
                }
                profile_lines = _load_profile_snippet(vendor_dir, "lag_member")
            else:
                ictx = _build_profile_context(
                    iface["config"], description=iface.get("description", "")
                )
                ictx["port_name"] = port_name
                profile_lines = _load_profile_snippet(
                    vendor_dir, iface["config"]["profile_name"]
                )

            lines = _render_lines([iface_tpl["header"]], ictx) + _render_lines(
                profile_lines, ictx
            )
            commands_by_section["interfaces"].extend(lines)
            output_blocks.append("\n".join(lines))

    flat_commands: list[str] = []
    for section in ("global", "vlans", "svis", "lags", "interfaces"):
        flat_commands.extend(commands_by_section[section])

    joiner = f"\n{sep}\n" if sep else "\n\n"
    config_text = (joiner.join(output_blocks) + "\n") if output_blocks else ""

    return RenderedConfig(
        target_vendor=target_vendor,
        commands=flat_commands,
        commands_by_section=commands_by_section,
        config_text=config_text,
        resolved_model=resolved,
    )


def render_device_config(
    device_model: dict[str, Any],
    target_vendor: str,
    catalog: ProfileCatalog,
    templates_dir: str | Path | None = None,
    project_dir: str | Path | None = None,
    *,
    include_global: bool = True,
    include_vlans: bool = True,
    include_svis: bool = True,
    include_lags: bool = True,
    include_interfaces: bool = True,
) -> str:
    """Convert a generic device model into a vendor-specific configuration string."""
    return render_device_sections(
        device_model,
        target_vendor=target_vendor,
        catalog=catalog,
        templates_dir=templates_dir,
        project_dir=project_dir,
        include_global=include_global,
        include_vlans=include_vlans,
        include_svis=include_svis,
        include_lags=include_lags,
        include_interfaces=include_interfaces,
    ).config_text
