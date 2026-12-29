#!/usr/bin/python
"""Ansible module: render a generic device model into a list of target vendor CLI commands."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any

import yaml


def _ensure_netdevops_importable(project_dir: str | None = None) -> None:
    """Append local src/ only as a fallback when netdevops is not already installed."""
    if importlib.util.find_spec("netdevops") is not None:
        return
    candidates: list[Path] = []
    if project_dir:
        candidates.append(Path(project_dir) / "src")
    candidates.append(Path(__file__).resolve().parents[2] / "src")
    for cand in candidates:
        if cand.is_dir() and str(cand) not in sys.path:
            sys.path.append(str(cand))


def run_render(params: dict[str, Any]) -> dict[str, Any]:
    """Core rendering logic (testable both inside Ansible and standalone)."""
    project_dir = params.get("project_dir")
    _ensure_netdevops_importable(project_dir)

    from netdevops.loader import load_profiles
    from netdevops.paths import resolve_asset_dir, write_text_private
    from netdevops.renderer import render_device_sections
    from netdevops.validator import validate_device_model

    device_model = params.get("device_model")
    device_path = params.get("device_path")
    if device_model is None and not device_path:
        raise ValueError("One of 'device_model' or 'device_path' must be provided")
    if device_model is None:
        device_model = yaml.safe_load(Path(device_path).read_text(encoding="utf-8"))

    target_vendor = params["target_vendor"]
    catalog = load_profiles(params.get("generic_config_dir"), project_dir=project_dir)
    templates_dir = resolve_asset_dir(
        params.get("templates_dir"), "vendor_templates", project_dir=project_dir
    )

    if params.get("validate_first", True):
        errors = validate_device_model(
            device_model,
            catalog,
            target_vendor=target_vendor,
            templates_dir=templates_dir,
        )
        if errors:
            raise ValueError(
                "Validation failed before render:\n- " + "\n- ".join(errors)
            )

    rendered = render_device_sections(
        device_model,
        target_vendor=target_vendor,
        catalog=catalog,
        templates_dir=templates_dir,
        include_global=params.get("include_global", False),
        include_vlans=params.get("include_vlans", True),
        include_svis=params.get("include_svis", False),
        include_lags=params.get("include_lags", True),
        include_interfaces=params.get("include_interfaces", True),
    )

    changed = False
    output_path = params.get("output_path")
    if output_path:
        out = Path(output_path)
        existing = out.read_text(encoding="utf-8") if out.is_file() else None
        if existing != rendered.config_text:
            write_text_private(out, rendered.config_text)
            changed = True

    return {
        "changed": changed,
        "target_vendor": rendered.target_vendor,
        "commands": rendered.commands,
        "commands_by_section": rendered.commands_by_section,
        "config_text": rendered.config_text,
        "resolved_model": rendered.resolved_model,
        "output_path": str(output_path) if output_path else None,
    }


def main() -> None:
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(
        argument_spec={
            "device_model": {"type": "dict", "required": False, "default": None},
            "device_path": {"type": "path", "required": False, "default": None},
            "target_vendor": {"type": "str", "required": True},
            # Safe defaults for plugging into an existing playbook that already owns global/SVI config
            "include_global": {"type": "bool", "required": False, "default": False},
            "include_vlans": {"type": "bool", "required": False, "default": True},
            "include_svis": {"type": "bool", "required": False, "default": False},
            "include_lags": {"type": "bool", "required": False, "default": True},
            "include_interfaces": {"type": "bool", "required": False, "default": True},
            "validate_first": {"type": "bool", "required": False, "default": True},
            "output_path": {"type": "path", "required": False, "default": None},
            "project_dir": {"type": "path", "required": False, "default": None},
            "generic_config_dir": {"type": "path", "required": False, "default": None},
            "templates_dir": {"type": "path", "required": False, "default": None},
        },
        mutually_exclusive=[("device_model", "device_path")],
        required_one_of=[("device_model", "device_path")],
        supports_check_mode=False,
    )

    try:
        res = run_render(module.params)
    except Exception as exc:  # noqa: BLE001
        module.fail_json(msg=str(exc))

    module.exit_json(**res)


if __name__ == "__main__":
    main()
