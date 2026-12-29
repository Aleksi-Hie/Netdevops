"""CLI for parsing, validating, resolving, rendering, and converting switch configs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

from .loader import load_profiles
from .matcher import load_vendor_rules
from .parsers import get_parser, list_parsers
from .paths import resolve_rules_file, write_text_private
from .renderer import list_target_vendors, render_device_config
from .resolver import resolve_device_config
from .validator import validate_device_model


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data):  # noqa: ARG002
        return True


def dump_yaml(data: Any) -> str:
    return yaml.dump(data, Dumper=_NoAliasDumper, sort_keys=False)


def dump_device_model_yaml(device_model: dict[str, Any]) -> str:
    """Format the middleman generic device model with clear section headers for human editing."""
    sections = [
        "# Generic Device State Model (human-editable middleman)",
        "# Edit interface profiles, VLAN labels, descriptions, or remap 1-based port keys before rendering.",
        dump_yaml({"schema_version": device_model.get("schema_version", "1.0")}).rstrip(),
        "",
        "# 1. GLOBAL",
        dump_yaml({"global": device_model.get("global", {})}).rstrip(),
        "",
        "# 2. INTERMEDIARY (VLANs, SVIs, LAGs)",
        dump_yaml({"intermediary": device_model.get("intermediary", {})}).rstrip(),
        "",
        "# 3. INTERFACE (1-based stack/slot/port -> profile or lag)",
        dump_yaml({"interface": device_model.get("interface", {})}).rstrip(),
    ]
    return "\n".join(sections) + "\n"


def _print_unmatched_report(result, stream=sys.stderr) -> None:
    """Print any interface lines or VLANs the parser could not match."""
    if not result.unmatched and not result.unmapped_vlans:
        print("[OK] All interfaces and VLANs matched cleanly.", file=stream)
        return

    print("\n=== Unmatched Configuration Report ===", file=stream)
    if result.unmapped_vlans:
        print(f"Unmapped VLAN IDs: {result.unmapped_vlans}", file=stream)

    for item in result.unmatched:
        status = (
            f"matched profile '{item.matched_profile}' (with leftover lines)"
            if item.matched_profile
            else "NO MATCHING PROFILE"
        )
        print(f"\n[{item.target}] -> {status}", file=stream)
        for line in item.unmatched_lines:
            print(f"  - {line}", file=stream)
    print("======================================\n", file=stream)


def _cmd_parse(args: argparse.Namespace) -> int:
    catalog = load_profiles(args.generic_config)
    rules_path = resolve_rules_file(args.vendor, args.rules)
    rules = load_vendor_rules(rules_path, catalog=catalog)
    parser = get_parser(args.vendor)

    config_text = Path(args.config).read_text(encoding="utf-8")
    result = parser.parse(
        config_text,
        rules=rules,
        catalog=catalog,
        default_profile_on_unmatched=args.default_profile,
    )

    _print_unmatched_report(result, stream=sys.stderr)

    if args.resolve:
        rendered = dump_yaml(resolve_device_config(result.device_model, catalog))
    else:
        rendered = dump_device_model_yaml(result.device_model)

    if args.output:
        write_text_private(Path(args.output), rendered)
    else:
        print(rendered, end="")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    catalog = load_profiles(args.generic_config)
    device_model = yaml.safe_load(Path(args.device).read_text(encoding="utf-8"))
    errors = validate_device_model(
        device_model,
        catalog,
        target_vendor=args.target,
        templates_dir=args.templates,
    )
    if errors:
        print(f"[FAILED] Found {len(errors)} validation error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"[OK] {args.device} is valid.")
    return 0


def _cmd_resolve(args: argparse.Namespace) -> int:
    catalog = load_profiles(args.generic_config)
    device_model = yaml.safe_load(Path(args.device).read_text(encoding="utf-8"))
    resolved = resolve_device_config(device_model, catalog)
    rendered = dump_yaml(resolved)

    if args.output:
        write_text_private(Path(args.output), rendered)
    else:
        print(rendered, end="")
    return 0


def _cmd_render(args: argparse.Namespace) -> int:
    catalog = load_profiles(args.generic_config)
    device_model = yaml.safe_load(Path(args.device).read_text(encoding="utf-8"))
    rendered = render_device_config(
        device_model,
        target_vendor=args.target,
        catalog=catalog,
        templates_dir=args.templates,
        include_global=not args.no_global,
        include_vlans=not args.no_vlans,
        include_svis=not args.no_svis,
        include_lags=not args.no_lags,
        include_interfaces=not args.no_interfaces,
    )
    if args.output:
        write_text_private(Path(args.output), rendered)
    else:
        print(rendered, end="")
    return 0


def _cmd_convert(args: argparse.Namespace) -> int:
    catalog = load_profiles(args.generic_config)
    rules_path = resolve_rules_file(args.source_vendor, args.rules)
    rules = load_vendor_rules(rules_path, catalog=catalog)
    parser = get_parser(args.source_vendor)

    config_text = Path(args.config).read_text(encoding="utf-8")
    result = parser.parse(
        config_text,
        rules=rules,
        catalog=catalog,
        default_profile_on_unmatched=args.default_profile,
    )
    _print_unmatched_report(result, stream=sys.stderr)

    rendered = render_device_config(
        result.device_model,
        target_vendor=args.target_vendor,
        catalog=catalog,
        templates_dir=args.templates,
        include_global=not args.no_global,
        include_vlans=not args.no_vlans,
        include_svis=not args.no_svis,
        include_lags=not args.no_lags,
        include_interfaces=not args.no_interfaces,
    )
    if args.output:
        write_text_private(Path(args.output), rendered)
    else:
        print(rendered, end="")
    return 0


def _cmd_list_vendors(_args: argparse.Namespace) -> int:
    for vendor in list_parsers():
        print(vendor)
    return 0


def _cmd_list_targets(args: argparse.Namespace) -> int:
    for vendor in list_target_vendors(args.templates):
        print(vendor)
    return 0


def _add_layer_filter_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--no-global", action="store_true", help="Omit global layer (hostname, default route)")
    subparser.add_argument("--no-vlans", action="store_true", help="Omit VLAN definitions")
    subparser.add_argument("--no-svis", action="store_true", help="Omit SVI interfaces")
    subparser.add_argument("--no-lags", action="store_true", help="Omit LAG interfaces")
    subparser.add_argument("--no-interfaces", action="store_true", help="Omit physical interfaces")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netdevops",
        description="Vendor-independent network switch parser, validator, resolver, and converter.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_parse = sub.add_parser("parse", help="Parse a raw vendor config into the generic model")
    p_parse.add_argument("--vendor", required=True, help="Source vendor OS parser name")
    p_parse.add_argument("--config", required=True, help="Path to raw running-config file")
    p_parse.add_argument("--rules", default=None, help="Path to vendor matching rules YAML")
    p_parse.add_argument("--generic-config", default=None, help="Path to generic_config/ directory")
    p_parse.add_argument("--default-profile", default=None, help="Fallback profile for unmatched ports (e.g. access_dot1x)")
    p_parse.add_argument("--resolve", action="store_true", help="Also expand all labels into a full generic config")
    p_parse.add_argument("--output", help="Write YAML output to file instead of stdout")
    p_parse.set_defaults(func=_cmd_parse)

    p_val = sub.add_parser("validate", help="Validate a human-edited generic device model YAML")
    p_val.add_argument("--device", required=True, help="Path to generic device state YAML")
    p_val.add_argument("--target", default=None, help="Optional target vendor to also verify profile snippets")
    p_val.add_argument("--generic-config", default=None, help="Path to generic_config/ directory")
    p_val.add_argument("--templates", default=None, help="Path to vendor_templates/ directory")
    p_val.set_defaults(func=_cmd_validate)

    p_resolve = sub.add_parser("resolve", help="Expand a generic device model into a full generic configuration")
    p_resolve.add_argument("--device", required=True, help="Path to generic device state YAML")
    p_resolve.add_argument("--generic-config", default=None, help="Path to generic_config/ directory")
    p_resolve.add_argument("--output", help="Write YAML output to file instead of stdout")
    p_resolve.set_defaults(func=_cmd_resolve)

    p_render = sub.add_parser("render", help="Render a generic device model into a target vendor config")
    p_render.add_argument("--device", required=True, help="Path to generic device state YAML")
    p_render.add_argument("--target", required=True, help="Target vendor template name (e.g. aruba_cx, cisco_ios, arista_eos)")
    p_render.add_argument("--generic-config", default=None, help="Path to generic_config/ directory")
    p_render.add_argument("--templates", default=None, help="Path to vendor_templates/ directory")
    _add_layer_filter_args(p_render)
    p_render.add_argument("--output", help="Write rendered vendor config to file instead of stdout")
    p_render.set_defaults(func=_cmd_render)

    p_convert = sub.add_parser("convert", help="Convert an EOL vendor config directly to a replacement vendor config")
    p_convert.add_argument("--from", dest="source_vendor", required=True, help="Source (EOL) vendor OS parser name")
    p_convert.add_argument("--to", dest="target_vendor", required=True, help="Target (replacement) vendor template name")
    p_convert.add_argument("--config", required=True, help="Path to source running-config file")
    p_convert.add_argument("--rules", default=None, help="Path to source vendor rules YAML")
    p_convert.add_argument("--generic-config", default=None, help="Path to generic_config/ directory")
    p_convert.add_argument("--templates", default=None, help="Path to vendor_templates/ directory")
    p_convert.add_argument("--default-profile", default=None, help="Fallback profile for unmatched ports (e.g. access_dot1x)")
    _add_layer_filter_args(p_convert)
    p_convert.add_argument("--output", help="Write rendered target config to file instead of stdout")
    p_convert.set_defaults(func=_cmd_convert)

    p_list = sub.add_parser("list-vendors", help="List available source vendor parsers")
    p_list.set_defaults(func=_cmd_list_vendors)

    p_targets = sub.add_parser("list-targets", help="List available target vendor templates")
    p_targets.add_argument("--templates", default=None, help="Path to vendor_templates/ directory")
    p_targets.set_defaults(func=_cmd_list_targets)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
