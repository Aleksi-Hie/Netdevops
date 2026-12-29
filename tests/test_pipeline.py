"""End-to-end tests for parsing, validation, wildcard resolving, rendering, and Ansible modules."""

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

import yaml

from netdevops.cli import main as cli_main
from netdevops.loader import load_profiles
from netdevops.matcher import load_vendor_rules
from netdevops.parsers import get_parser, list_parsers
from netdevops.paths import resolve_asset_dir, resolve_rules_file
from netdevops.renderer import (
    list_target_vendors,
    render_device_config,
    render_device_sections,
)
from netdevops.resolver import ResolutionError, resolve_device_config
from netdevops.validator import validate_device_model

ROOT = Path(__file__).resolve().parent.parent
GENERIC_DIR = ROOT / "generic_config"
RULES_DIR = ROOT / "parser_rules"
TEMPLATES_DIR = ROOT / "vendor_templates"
EXAMPLES_DIR = ROOT / "examples"
ANSIBLE_LIB_DIR = ROOT / "ansible" / "library"


def _load_ansible_module(name: str):
    path = ANSIBLE_LIB_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class TestNetDevOpsPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_profiles(GENERIC_DIR)

    def test_load_profiles_layers_aligned_with_templates(self) -> None:
        self.assertIn("access_switch", self.catalog.global_profiles)
        self.assertIn("vlans", self.catalog.intermediary)
        self.assertIn("dot1x_profiles", self.catalog.intermediary)
        expected_profiles = {"access_dot1x", "access_static", "trunk", "unused"}
        self.assertEqual(set(self.catalog.interface_profiles.keys()), expected_profiles)

        # Every target vendor must have snippets for every generic interface profile + lag_member
        for target in list_target_vendors(TEMPLATES_DIR):
            snippets = {
                p.stem for p in (TEMPLATES_DIR / target / "profiles").glob("*.yml")
            }
            self.assertTrue(
                expected_profiles.issubset(snippets),
                f"Target '{target}' missing profile snippets: {expected_profiles - snippets}",
            )
            self.assertIn("lag_member", snippets)

    def test_resolve_guideline_example_device(self) -> None:
        device_model = yaml.safe_load(
            (EXAMPLES_DIR / "sw-access-floor2.yml").read_text(encoding="utf-8")
        )
        errors = validate_device_model(
            device_model, self.catalog, target_vendor="aruba_cx", templates_dir=TEMPLATES_DIR
        )
        self.assertEqual(errors, [])

        resolved = resolve_device_config(device_model, self.catalog)
        self.assertEqual(resolved["global"]["hostname"], "sw-access-floor2")
        self.assertEqual(resolved["intermediary"]["vlans"]["printers_fl2"]["id"], 105)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["id"], 105)
        self.assertEqual(resolved["interface"]["1/1/48"]["config"]["access_vlan"]["id"], 999)
        self.assertEqual(resolved["interface"]["1/2/1"]["type"], "lag_member")

    def test_unused_profile_optional_vlan_omitted_when_absent(self) -> None:
        model = {
            "global": {"hostname": "sw-no-blackhole", "profile": "access_switch"},
            "intermediary": {"vlans": {}, "svis": {}, "lags": {}},
            "interface": {
                "1/1/1": {"profile": "unused", "description": "Spare port"}
            },
        }
        self.assertEqual(
            validate_device_model(model, self.catalog, target_vendor="aruba_cx"),
            [],
        )
        rendered = render_device_sections(
            model, "aruba_cx", self.catalog, include_global=False, include_svis=False
        )
        self.assertIn("interface 1/1/1", rendered.commands)
        self.assertIn("    shutdown", rendered.commands)
        self.assertFalse(any("vlan access" in cmd for cmd in rendered.commands))

    def test_resolve_rejects_profile_and_lag_together(self) -> None:
        bad = {
            "global": {"hostname": "bad-sw", "profile": "access_switch"},
            "intermediary": {
                "vlans": {"mgmt": {"id": 10, "name": "MANAGEMENT"}},
                "svis": {},
                "lags": {
                    "lag_1": {"id": 1, "lacp": "lacp_active", "profile": "trunk"}
                },
            },
            "interface": {
                "1/1/1": {"profile": "access_dot1x", "lag": "lag_1", "description": "bad"}
            },
        }
        with self.assertRaises(ResolutionError):
            resolve_device_config(bad, self.catalog)

    def test_resolve_rejects_missing_required_wildcard_vlan(self) -> None:
        bad = {
            "global": {"hostname": "bad-sw", "profile": "access_switch"},
            "intermediary": {"vlans": {}, "svis": {}, "lags": {}},
            "interface": {
                "1/1/1": {"profile": "access_static", "description": "missing vlan"}
            },
        }
        with self.assertRaises(ResolutionError):
            resolve_device_config(bad, self.catalog)

    def test_validator_collects_multiple_human_edit_errors_at_once(self) -> None:
        broken = {
            "global": {"hostname": "sw-broken", "profile": "nonexistent_global"},
            "intermediary": {
                "vlans": {"mgmt": {"id": 10, "name": "MANAGEMENT"}},
                "svis": {"mgmt": {"vlan": "missing_vlan", "ipv4": "10.0.0.1/24"}},
                "lags": {},
            },
            "interface": {
                "1/0/1": {"profile": None, "description": "Unmatched port"},
                "1/1/2": {"profile": "access_static", "description": "Forgot vlan"},
                "1/1/3": {"profile": "typo_profile", "description": "Bad profile"},
                "1/1/4": {"lag": "missing_lag", "description": "Bad lag"},
            },
        }
        errors = validate_device_model(
            broken, self.catalog, target_vendor="aruba_cx", templates_dir=TEMPLATES_DIR
        )
        self.assertGreaterEqual(len(errors), 6)
        joined = "\n".join(errors)
        self.assertIn("nonexistent_global", joined)
        self.assertIn("missing_vlan", joined)
        self.assertIn("1-based 'stack/slot/port'", joined)
        self.assertIn("unresolved profile (null)", joined)
        self.assertIn("requires parameter 'vlan'", joined)
        self.assertIn("typo_profile", joined)
        self.assertIn("missing_lag", joined)

    def test_parse_cisco_ios_wildcards_and_vlan_discovery(self) -> None:
        self.assertIn("cisco_ios", list_parsers())
        rules = load_vendor_rules(RULES_DIR / "cisco_ios.yml", catalog=self.catalog)
        parser = get_parser("cisco_ios")
        raw_cfg = (EXAMPLES_DIR / "raw_cisco_ios.cfg").read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        self.assertEqual(model["intermediary"]["vlans"]["mgmt"], {"id": 10, "name": "MANAGEMENT"})
        self.assertEqual(model["intermediary"]["vlans"]["printers_fl2"], {"id": 105, "name": "PRINTERS_FL2"})
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(model["interface"]["1/1/2"]["vlan"], "printers_fl2")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "trunk")
        self.assertEqual(model["interface"]["1/1/24"]["native_vlan"], "wifi_ap_mgmt")
        self.assertEqual(model["interface"]["1/1/24"]["allowed_vlans"], ["corp_users", "wifi_ap_mgmt"])
        self.assertEqual(model["interface"]["1/1/48"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/1/48"]["vlan"], "unused_ports")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")

        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("speed 100", result.unmatched[0].unmatched_lines)

    def test_parse_aruba_cx_wildcards_and_vlan_discovery(self) -> None:
        self.assertIn("aruba_cx", list_parsers())
        rules = load_vendor_rules(RULES_DIR / "aruba_cx.yml", catalog=self.catalog)
        parser = get_parser("aruba_cx")
        raw_cfg = (EXAMPLES_DIR / "raw_aruba_cx.cfg").read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        self.assertEqual(model["intermediary"]["vlans"]["printers_fl3"], {"id": 105, "name": "PRINTERS_FL3"})
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(model["interface"]["1/1/2"]["vlan"], "printers_fl3")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "trunk")
        self.assertEqual(model["interface"]["1/1/48"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/1/48"]["vlan"], "unused_ports")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")
        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("rate-limit broadcast 10 pps", result.unmatched[0].unmatched_lines)

    def test_aruba_cx_nested_dot1x_enable_vs_disabled(self) -> None:
        rules = load_vendor_rules(RULES_DIR / "aruba_cx.yml", catalog=self.catalog)
        parser = get_parser("aruba_cx")
        cfg = """\
hostname sw-dot1x-test
vlan 105
    name PRINTERS
interface 1/1/1
    vlan access 105
    aaa authentication port-access dot1x authenticator
        max-eapol-requests 2
        max-retries 2
        quiet-period 30
        enable
interface 1/1/2
    vlan access 105
    aaa authentication port-access dot1x authenticator
        max-eapol-requests 2
        quiet-period 30
"""
        result = parser.parse(cfg, rules=rules, catalog=self.catalog)
        self.assertEqual(result.device_model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(result.device_model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(result.device_model["interface"]["1/1/2"]["vlan"], "printers")
        self.assertEqual(result.unmatched, [])

    def test_cisco_ios_dot1x_ibns1_ibns2_and_disabled(self) -> None:
        rules = load_vendor_rules(RULES_DIR / "cisco_ios.yml", catalog=self.catalog)
        parser = get_parser("cisco_ios")
        cfg = """\
hostname sw-cisco-dot1x
vlan 105
 name PRINTERS
interface GigabitEthernet1/0/1
 switchport mode access
 switchport access vlan 105
 dot1x pae authenticator
 authentication port-control auto
interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 105
 dot1x pae authenticator
 service-policy type control subscriber DOT1X_POLICY
interface GigabitEthernet1/0/3
 switchport mode access
 switchport access vlan 105
 dot1x pae authenticator
 authentication port-control force-authorized
"""
        result = parser.parse(cfg, rules=rules, catalog=self.catalog)
        self.assertEqual(result.device_model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(result.device_model["interface"]["1/1/2"]["profile"], "access_dot1x")
        self.assertEqual(result.device_model["interface"]["1/1/3"]["profile"], "access_static")
        self.assertEqual(result.device_model["interface"]["1/1/3"]["vlan"], "printers")
        self.assertEqual(result.unmatched, [])

    def test_parse_dell_os6_n2024p_end_to_end(self) -> None:
        self.assertIn("dell_os6", list_parsers())
        rules = load_vendor_rules(RULES_DIR / "dell_os6.yml", catalog=self.catalog)
        parser = get_parser("dell_os6")
        raw_cfg = (EXAMPLES_DIR / "raw_dell_n2024p.cfg").read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        self.assertEqual(model["global"]["hostname"], "sw-dell-n2024p")
        self.assertEqual(model["intermediary"]["vlans"]["printers_dell"], {"id": 105, "name": "PRINTERS_DELL"})
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(model["interface"]["1/1/2"]["vlan"], "printers_dell")
        self.assertEqual(model["interface"]["1/1/23"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/1/23"]["vlan"], "unused_ports")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "trunk")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")
        self.assertEqual(list(model["intermediary"]["lags"].keys()), ["lag_1"])

    def _assert_common_edge_switch(
        self,
        vendor: str,
        cfg_file: str,
        expected_hostname: str,
        expected_ip: str,
        expected_printer_label: str,
        expected_lag_key: str,
        expected_lag_ports: tuple[str, str],
        expected_unmatched_substr: str,
    ) -> None:
        self.assertIn(vendor, list_parsers())
        rules = load_vendor_rules(RULES_DIR / f"{vendor}.yml", catalog=self.catalog)
        parser = get_parser(vendor)
        raw_cfg = (EXAMPLES_DIR / cfg_file).read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        self.assertEqual(model["global"]["hostname"], expected_hostname)
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["ipv4"], expected_ip)
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["gateway"], "10.10.10.1")
        self.assertEqual(model["intermediary"]["vlans"][expected_printer_label]["id"], 105)
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(model["interface"]["1/1/2"]["vlan"], expected_printer_label)
        self.assertEqual(model["interface"]["1/1/23"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "trunk")
        for lag_port in expected_lag_ports:
            self.assertEqual(model["interface"][lag_port]["lag"], expected_lag_key)

        self.assertEqual(len(result.unmatched), 1)
        self.assertTrue(
            any(expected_unmatched_substr in ln for ln in result.unmatched[0].unmatched_lines),
        )

        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["id"], 105)

    def test_parse_all_remaining_eol_vendors(self) -> None:
        cases = [
            ("aruba_procurve", "raw_aruba_procurve.cfg", "sw-procurve-2930f", "10.10.10.5/24", "printers_hp", "lag_1", ("1/1/25", "1/1/26"), "speed-duplex 100-full"),
            ("juniper_junos", "raw_juniper_junos.cfg", "sw-juniper-ex3400", "10.10.10.6/24", "printers_jnpr", "lag_1", ("1/3/1", "1/3/2"), "ether-options speed 100m"),
            ("extreme_exos", "raw_extreme_exos.cfg", "sw-extreme-x440", "10.10.10.7/24", "printers_ex", "lag_25", ("1/1/25", "1/1/26"), "auto off speed 100 duplex full"),
            ("arista_eos", "raw_arista_eos.cfg", "sw-arista-720xp", "10.10.10.8/24", "printers_arista", "lag_1", ("1/1/25", "1/1/26"), "speed forced 100full"),
            ("alcatel_aos", "raw_alcatel_aos.cfg", "sw-alcatel-os6860", "10.10.10.9/24", "printers_alu", "lag_1", ("1/1/25", "1/1/26"), "speed 100"),
        ]
        for case in cases:
            with self.subTest(vendor=case[0]):
                self._assert_common_edge_switch(*case)

    def test_round_trip_conversions(self) -> None:
        """Verify EOL -> generic -> target -> re-parse produces identical generic state."""
        pairs = [
            ("dell_os6", "raw_dell_n2024p.cfg", "aruba_cx"),
            ("aruba_procurve", "raw_aruba_procurve.cfg", "cisco_ios"),
            ("cisco_ios", "raw_cisco_ios.cfg", "arista_eos"),
        ]
        for src_vendor, cfg_file, dst_vendor in pairs:
            with self.subTest(src=src_vendor, dst=dst_vendor):
                src_rules = load_vendor_rules(RULES_DIR / f"{src_vendor}.yml", catalog=self.catalog)
                dst_rules = load_vendor_rules(RULES_DIR / f"{dst_vendor}.yml", catalog=self.catalog)

                raw_cfg = (EXAMPLES_DIR / cfg_file).read_text(encoding="utf-8")
                src_model = get_parser(src_vendor).parse(
                    raw_cfg, rules=src_rules, catalog=self.catalog
                ).device_model

                rendered = render_device_config(
                    src_model, dst_vendor, self.catalog, templates_dir=TEMPLATES_DIR
                )
                reparsed = get_parser(dst_vendor).parse(
                    rendered, rules=dst_rules, catalog=self.catalog
                )

                self.assertEqual(reparsed.unmatched, [], f"Round-trip {src_vendor}->{dst_vendor} had unmatched lines: {reparsed.unmatched}")
                self.assertEqual(reparsed.device_model["global"], src_model["global"])
                self.assertEqual(reparsed.device_model["intermediary"]["vlans"], src_model["intermediary"]["vlans"])
                self.assertEqual(reparsed.device_model["intermediary"]["svis"], src_model["intermediary"]["svis"])
                self.assertEqual(reparsed.device_model["intermediary"]["lags"], src_model["intermediary"]["lags"])
                self.assertEqual(reparsed.device_model["interface"], src_model["interface"])

    def test_layer_selective_rendering_and_command_list(self) -> None:
        device_model = yaml.safe_load(
            (EXAMPLES_DIR / "sw-access-floor2.yml").read_text(encoding="utf-8")
        )
        res = render_device_sections(
            device_model,
            "aruba_cx",
            self.catalog,
            include_global=False,
            include_svis=False,
        )
        self.assertEqual(res.commands_by_section["global"], [])
        self.assertEqual(res.commands_by_section["svis"], [])
        self.assertTrue(len(res.commands_by_section["vlans"]) > 0)
        self.assertTrue(len(res.commands_by_section["lags"]) > 0)
        self.assertTrue(len(res.commands_by_section["interfaces"]) > 0)

        # Flat commands list must have no '!' separators, no hostname, no ip route, no SVI
        self.assertNotIn("!", res.commands)
        self.assertFalse(any(c.startswith("hostname ") for c in res.commands))
        self.assertFalse(any(c.startswith("ip route ") for c in res.commands))
        self.assertFalse(any(c.startswith("interface vlan ") for c in res.commands))
        self.assertIn("interface 1/1/2", res.commands)
        self.assertIn("    vlan access 105", res.commands)

    def test_cwd_independent_asset_resolution(self) -> None:
        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                os.chdir(tmpdir)
                cat = load_profiles()
                self.assertIn("access_static", cat.interface_profiles)
                self.assertTrue(resolve_rules_file("dell_os6").is_file())
                self.assertTrue(resolve_asset_dir(None, "vendor_templates").is_dir())
                self.assertIn("aruba_cx", list_target_vendors())
            finally:
                os.chdir(orig_cwd)

    def test_ansible_modules_end_to_end_with_human_edit(self) -> None:
        mod_parse = _load_ansible_module("netdevops_parse")
        mod_validate = _load_ansible_module("netdevops_validate")
        mod_render = _load_ansible_module("netdevops_render")

        raw_cfg = (EXAMPLES_DIR / "raw_dell_n2024p.cfg").read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            model_file = Path(tmpdir) / "devices" / "sw-dell-n2024p.yml"

            # Stage 1: Ansible pulls config text over mgmt network -> netdevops_parse
            p1 = mod_parse.run_parse(
                {
                    "vendor": "dell_os6",
                    "config_text": raw_cfg,
                    "output_path": str(model_file),
                }
            )
            self.assertTrue(p1["changed"])
            self.assertEqual(p1["unmatched_count"], 1)
            self.assertTrue(model_file.is_file())

            # Idempotency check: re-running with same input reports changed=False
            p2 = mod_parse.run_parse(
                {
                    "vendor": "dell_os6",
                    "config_text": raw_cfg,
                    "output_path": str(model_file),
                }
            )
            self.assertFalse(p2["changed"])

            # Human Checkpoint: edit the middleman YAML (remap port 1/1/2 -> 1/1/10 & update desc)
            edited = yaml.safe_load(model_file.read_text(encoding="utf-8"))
            port2 = edited["interface"].pop("1/1/2")
            port2["description"] = "Floor 4 Printer (Remapped)"
            edited["interface"]["1/1/10"] = port2
            model_file.write_text(yaml.safe_dump(edited, sort_keys=False), encoding="utf-8")

            # Validate human-edited file against aruba_cx target
            v_res = mod_validate.run_validate(
                {"device_path": str(model_file), "target_vendor": "aruba_cx"}
            )
            self.assertTrue(v_res["valid"])
            self.assertEqual(v_res["errors"], [])

            # Stage 2: Render inside existing playbook (defaults: include_global=False, include_svis=False)
            r_res = mod_render.run_render(
                {"device_path": str(model_file), "target_vendor": "aruba_cx"}
            )
            cmds = r_res["commands"]
            self.assertIsInstance(cmds, list)
            self.assertFalse(any(c.startswith("hostname ") for c in cmds))
            self.assertFalse(any(c.startswith("interface vlan ") for c in cmds))
            self.assertIn("interface 1/1/10", cmds)
            self.assertIn("    description Floor 4 Printer (Remapped)", cmds)
            self.assertIn("    vlan access 105", cmds)
            self.assertNotIn("interface 1/1/2", cmds)

    def test_cli_validate_exit_codes(self) -> None:
        rc = cli_main(["validate", "--device", str(EXAMPLES_DIR / "sw-access-floor2.yml"), "--target", "aruba_cx"])
        self.assertEqual(rc, 0)

    def test_unused_vlans_copied_and_rendered_across_all_vendors(self) -> None:
        """VLANs declared on a switch must be preserved and rendered even if unused by any interface."""
        vendor_snippets = {
            "cisco_ios": "hostname sw1\nvlan 50\n name SPARE_LAB\nvlan 60,61\n",
            "aruba_cx": "hostname sw1\nvlan 50\n    name SPARE_LAB\nvlan 60-61\n",
            "dell_os6": 'hostname "sw1"\nvlan 50,60-61\nexit\nvlan 50\nname "SPARE_LAB"\nexit\n',
            "aruba_procurve": 'hostname "sw1"\nvlan 50\n   name "SPARE_LAB"\n   exit\nvlan 60\n   exit\nvlan 61\n   exit\n',
            "juniper_junos": "set system host-name sw1\nset vlans SPARE_LAB vlan-id 50\nset vlans V60 vlan-id 60\nset vlans V61 vlan-id 61\n",
            "extreme_exos": 'configure snmp sysName "sw1"\ncreate vlan "SPARE_LAB"\nconfigure vlan SPARE_LAB tag 50\ncreate vlan "V60" tag 60\ncreate vlan "V61" tag 61\n',
            "arista_eos": "hostname sw1\nvlan 50\n   name SPARE_LAB\nvlan 60-61\n",
            "alcatel_aos": 'system name "sw1"\nvlan 50 name "SPARE_LAB"\nvlan 60 admin-state enable\nvlan 61\n',
        }
        for vendor, cfg in vendor_snippets.items():
            with self.subTest(vendor=vendor):
                rules = load_vendor_rules(RULES_DIR / f"{vendor}.yml", catalog=self.catalog)
                result = get_parser(vendor).parse(cfg, rules=rules, catalog=self.catalog)
                vlans = result.device_model["intermediary"]["vlans"]
                ids = {v["id"] for v in vlans.values()}
                self.assertEqual(ids, {50, 60, 61})
                self.assertEqual(vlans["spare_lab"], {"id": 50, "name": "SPARE_LAB"})
                self.assertEqual(result.device_model["interface"], {})

                # Verify all 3 unused VLANs render into target configs (even with global/SVI off)
                for target in ("aruba_cx", "cisco_ios", "arista_eos"):
                    rendered = render_device_sections(
                        result.device_model,
                        target,
                        self.catalog,
                        include_global=False,
                        include_svis=False,
                    )
                    self.assertIn("vlan 50", rendered.commands)
                    self.assertTrue(any("SPARE_LAB" in c for c in rendered.commands))
                    self.assertIn("vlan 60", rendered.commands)
                    self.assertIn("vlan 61", rendered.commands)


if __name__ == "__main__":
    unittest.main()
