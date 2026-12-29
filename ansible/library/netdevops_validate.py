#!/usr/bin/python
"""Ansible module: validate a human-edited generic device model YAML before rendering."""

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


def run_validate(params: dict[str, Any]) -> dict[str, Any]:
    """Core validation logic (testable both inside Ansible and standalone)."""
    project_dir = params.get("project_dir")
    _ensure_netdevops_importable(project_dir)

    from netdevops.loader import load_profiles
    from netdevops.paths import resolve_asset_dir
    from netdevops.validator import validate_device_model

    device_model = params.get("device_model")
    device_path = params.get("device_path")
    if device_model is None and not device_path:
        raise ValueError("One of 'device_model' or 'device_path' must be provided")
    if device_model is None:
        device_model = yaml.safe_load(Path(device_path).read_text(encoding="utf-8"))

    catalog = load_profiles(params.get("generic_config_dir"), project_dir=project_dir)
    templates_dir = resolve_asset_dir(
        params.get("templates_dir"), "vendor_templates", project_dir=project_dir
    )
    errors = validate_device_model(
        device_model,
        catalog,
        target_vendor=params.get("target_vendor"),
        templates_dir=templates_dir,
    )
    return {
        "changed": False,
        "valid": len(errors) == 0,
        "errors": errors,
        "error_count": len(errors),
    }


def main() -> None:
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(
        argument_spec={
            "device_model": {"type": "dict", "required": False, "default": None},
            "device_path": {"type": "path", "required": False, "default": None},
            "target_vendor": {"type": "str", "required": False, "default": None},
            "project_dir": {"type": "path", "required": False, "default": None},
            "generic_config_dir": {"type": "path", "required": False, "default": None},
            "templates_dir": {"type": "path", "required": False, "default": None},
        },
        mutually_exclusive=[("device_model", "device_path")],
        required_one_of=[("device_model", "device_path")],
        supports_check_mode=True,
    )

    try:
        res = run_validate(module.params)
    except Exception as exc:  # noqa: BLE001
        module.fail_json(msg=str(exc))

    if not res["valid"]:
        module.fail_json(
            msg=f"Generic device model failed validation with {res['error_count']} error(s)",
            **res,
        )

    module.exit_json(**res)


if __name__ == "__main__":
    main()
