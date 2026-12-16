"""End-to-end tests for profile loading, resolving, and multi-vendor parsing."""

from pathlib import Path
import unittest

import yaml

from netdevops.loader import load_profiles
from netdevops.matcher import load_vendor_rules
from netdevops.parsers import get_parser, list_parsers
from netdevops.resolver import ResolutionError, resolve_device_config

ROOT = Path(__file__).resolve().parent.parent
GENERIC_DIR = ROOT / "generic_config"
RULES_DIR = ROOT / "parser_rules"
EXAMPLES_DIR = ROOT / "examples"


class TestNetDevOpsPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_profiles(GENERIC_DIR)

    def test_load_profiles_layers(self) -> None:
        self.assertIn("access_switch", self.catalog.global_profiles)
        self.assertIn("vlans", self.catalog.intermediary)
        self.assertIn("dot1x_profiles", self.catalog.intermediary)
        self.assertIn("workstation", self.catalog.interface_profiles)
        self.assertIn("ap_trunk", self.catalog.interface_profiles)

    def test_resolve_example_device(self) -> None:
        device_model = yaml.safe_load(
            (EXAMPLES_DIR / "sw-access-floor2.yml").read_text(encoding="utf-8")
        )
        resolved = resolve_device_config(device_model, self.catalog)

        self.assertEqual(resolved["global"]["hostname"], "sw-access-floor2")
        self.assertEqual(resolved["global"]["role"], "access")
        self.assertEqual(resolved["intermediary"]["vlans"]["users"]["id"], 20)
        self.assertEqual(resolved["intermediary"]["svis"]["mgmt"]["vlan"]["id"], 10)
        self.assertEqual(resolved["intermediary"]["lags"]["core_uplink"]["lacp"]["mode"], "active")

        port1 = resolved["interface"]["1/1/1"]
        self.assertEqual(port1["port"], {"stack": 1, "slot": 1, "port": 1})
        self.assertEqual(port1["config"]["access_vlan"]["id"], 20)
        self.assertEqual(port1["config"]["voice_vlan"]["id"], 30)
        self.assertEqual(port1["config"]["dot1x"]["host_mode"], "multi_domain")

        lag_member = resolved["interface"]["1/2/1"]
        self.assertEqual(lag_member["type"], "lag_member")
        self.assertEqual(lag_member["lag"]["id"], 1)

    def test_resolve_rejects_profile_and_lag_together(self) -> None:
        bad = {
            "global": {"hostname": "bad-sw", "profile": "access_switch"},
            "intermediary": {
                "vlans": ["mgmt"],
                "svis": {},
                "lags": {
                    "lag_1": {"id": 1, "lacp": "lacp_active", "profile": "uplink_trunk"}
                },
            },
            "interface": {
                "1/1/1": {"profile": "workstation", "lag": "lag_1", "description": "bad"}
            },
        }
        with self.assertRaises(ResolutionError):
            resolve_device_config(bad, self.catalog)

    def test_parse_cisco_ios_and_report_unmatched(self) -> None:
        self.assertIn("cisco_ios", list_parsers())
        rules = load_vendor_rules(RULES_DIR / "cisco_ios.yml", catalog=self.catalog)
        parser = get_parser("cisco_ios")
        raw_cfg = (EXAMPLES_DIR / "raw_cisco_ios.cfg").read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        self.assertEqual(model["global"]["hostname"], "sw-access-floor2")
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "workstation")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "ap_trunk")
        self.assertEqual(model["interface"]["1/1/48"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["ipv4"], "10.10.10.2/24")
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["gateway"], "10.10.10.1")

        # Port 1/1/2 (Gi1/0/2) has unmatched lines: speed 100, duplex full, storm-control
        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("1/1/2", result.unmatched[0].target)
        self.assertEqual(result.unmatched[0].matched_profile, "workstation")
        self.assertIn("speed 100", result.unmatched[0].unmatched_lines)
        self.assertIn("storm-control broadcast level 5.00", result.unmatched[0].unmatched_lines)

        # Ensure parsed model resolves cleanly into full generic config
        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["interface"]["1/1/1"]["config"]["access_vlan"]["id"], 20)

    def test_parse_aruba_cx_and_report_unmatched(self) -> None:
        self.assertIn("aruba_cx", list_parsers())
        rules = load_vendor_rules(RULES_DIR / "aruba_cx.yml", catalog=self.catalog)
        parser = get_parser("aruba_cx")
        raw_cfg = (EXAMPLES_DIR / "raw_aruba_cx.cfg").read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        self.assertEqual(model["global"]["hostname"], "sw-access-floor3")
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "workstation")
        self.assertEqual(model["interface"]["1/1/48"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["ipv4"], "10.10.10.3/24")

        # Port 1/1/2 has unmatched rate-limit line
        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("1/1/2", result.unmatched[0].target)
        self.assertIn("rate-limit broadcast 10 pps", result.unmatched[0].unmatched_lines)

        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["intermediary"]["lags"]["lag_1"]["lacp"]["mode"], "active")


if __name__ == "__main__":
    unittest.main()
