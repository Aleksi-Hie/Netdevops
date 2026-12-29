#!/usr/bin/python
"""Ansible module: parse a raw EOL switch config into the human-editable generic YAML model."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any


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


def run_parse(params: dict[str, Any]) -> dict[str, Any]:
    """Core execution logic (testable both inside Ansible and standalone)."""
    project_dir = params.get("project_dir")
    _ensure_netdevops_importable(project_dir)

    from netdevops.cli import dump_device_model_yaml
    from netdevops.loader import load_profiles
    from netdevops.matcher import load_vendor_rules
    from netdevops.parsers import get_parser
    from netdevops.paths import resolve_rules_file, write_text_private

    vendor = params["vendor"]
    config_text = params.get("config_text")
    config_path = params.get("config_path")

    if not config_text and not config_path:
        raise ValueError("One of 'config_text' or 'config_path' must be provided")
    if config_text is None:
        config_text = Path(config_path).read_text(encoding="utf-8")

    catalog = load_profiles(params.get("generic_config_dir"), project_dir=project_dir)
    rules_path = resolve_rules_file(
        vendor, params.get("rules_path"), project_dir=project_dir
    )
    rules = load_vendor_rules(rules_path, catalog=catalog)
    parser = get_parser(vendor)

    result = parser.parse(
        config_text,
        rules=rules,
        catalog=catalog,
        default_profile_on_unmatched=params.get("default_profile_on_unmatched"),
    )
    unmatched = [item.to_dict() for item in result.unmatched]
    yaml_text = dump_device_model_yaml(result.device_model)

    changed = False
    output_path = params.get("output_path")
    if output_path:
        out = Path(output_path)
        existing = out.read_text(encoding="utf-8") if out.is_file() else None
        if existing != yaml_text:
            write_text_private(out, yaml_text)
            changed = True

    return {
        "changed": changed,
        "device_model": result.device_model,
        "device_model_yaml": yaml_text,
        "unmatched": unmatched,
        "unmatched_count": len(unmatched),
        "output_path": str(output_path) if output_path else None,
    }


def main() -> None:
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(
        argument_spec={
            "vendor": {"type": "str", "required": True},
            "config_text": {
                "type": "str",
                "required": False,
                "default": None,
                "no_log": True,
            },
            "config_path": {"type": "path", "required": False, "default": None},
            "output_path": {"type": "path", "required": False, "default": None},
            "project_dir": {"type": "path", "required": False, "default": None},
            "generic_config_dir": {"type": "path", "required": False, "default": None},
            "rules_path": {"type": "path", "required": False, "default": None},
            "default_profile_on_unmatched": {
                "type": "str",
                "required": False,
                "default": None,
            },
            "fail_on_unmatched": {"type": "bool", "required": False, "default": False},
        },
        mutually_exclusive=[("config_text", "config_path")],
        required_one_of=[("config_text", "config_path")],
        supports_check_mode=False,
    )

    try:
        res = run_parse(module.params)
    except Exception as exc:  # noqa: BLE001
        module.fail_json(msg=str(exc))

    if module.params["fail_on_unmatched"] and res["unmatched_count"] > 0:
        module.fail_json(
            msg=f"Found {res['unmatched_count']} interface(s)/LAG(s) with unmatched lines",
            **res,
        )

    module.exit_json(**res)


if __name__ == "__main__":
    main()
