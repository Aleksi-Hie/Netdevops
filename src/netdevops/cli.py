"""CLI for parsing vendor configs into generic models and resolving full generic configs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from .loader import load_profiles
from .matcher import load_vendor_rules
from .parsers import get_parser, list_parsers
from .resolver import resolve_device_config


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data):  # noqa: ARG002
        return True


def _dump_yaml(data) -> str:
    return yaml.dump(data, Dumper=_NoAliasDumper, sort_keys=False)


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
    rules_path = (
        Path(args.rules)
        if args.rules
        else Path("parser_rules") / f"{args.vendor}.yml"
    )
    rules = load_vendor_rules(rules_path, catalog=catalog)
    parser = get_parser(args.vendor)

    config_text = Path(args.config).read_text(encoding="utf-8")
    result = parser.parse(config_text, rules=rules, catalog=catalog)

    _print_unmatched_report(result, stream=sys.stderr)

    output_data = (
        resolve_device_config(result.device_model, catalog)
        if args.resolve
        else result.device_model
    )
    rendered = _dump_yaml(output_data)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


def _cmd_resolve(args: argparse.Namespace) -> int:
    catalog = load_profiles(args.generic_config)
    device_model = yaml.safe_load(Path(args.device).read_text(encoding="utf-8"))
    resolved = resolve_device_config(device_model, catalog)
    rendered = _dump_yaml(resolved)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


def _cmd_list_vendors(_args: argparse.Namespace) -> int:
    for vendor in list_parsers():
        print(vendor)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netdevops",
        description="Vendor-independent network switch parser and generic model compiler.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_parse = sub.add_parser("parse", help="Parse a raw vendor config into the generic model")
    p_parse.add_argument("--vendor", required=True, help="Vendor OS parser name (e.g. cisco_ios, aruba_cx)")
    p_parse.add_argument("--config", required=True, help="Path to raw running-config file")
    p_parse.add_argument("--rules", help="Path to vendor matching rules YAML (default: parser_rules/<vendor>.yml)")
    p_parse.add_argument("--generic-config", default="generic_config", help="Path to generic_config/ directory")
    p_parse.add_argument("--resolve", action="store_true", help="Also expand all labels into a full generic config")
    p_parse.add_argument("--output", help="Write YAML output to file instead of stdout")
    p_parse.set_defaults(func=_cmd_parse)

    p_resolve = sub.add_parser("resolve", help="Expand a generic device model into a full generic configuration")
    p_resolve.add_argument("--device", required=True, help="Path to generic device state YAML")
    p_resolve.add_argument("--generic-config", default="generic_config", help="Path to generic_config/ directory")
    p_resolve.add_argument("--output", help="Write YAML output to file instead of stdout")
    p_resolve.set_defaults(func=_cmd_resolve)

    p_list = sub.add_parser("list-vendors", help="List available vendor parsers")
    p_list.set_defaults(func=_cmd_list_vendors)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
