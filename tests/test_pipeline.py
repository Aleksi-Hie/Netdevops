"""End-to-end tests for profile loading, wildcard resolving, and multi-vendor parsing."""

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
        self.assertIn("access_dot1x", self.catalog.interface_profiles)
        self.assertIn("access_static", self.catalog.interface_profiles)
        self.assertIn("trunk", self.catalog.interface_profiles)

    def test_resolve_static_example_device_backward_compatible(self) -> None:
        device_model = yaml.safe_load(
            (EXAMPLES_DIR / "sw-access-floor2.yml").read_text(encoding="utf-8")
        )
        resolved = resolve_device_config(device_model, self.catalog)

        self.assertEqual(resolved["global"]["hostname"], "sw-access-floor2")
        self.assertEqual(resolved["intermediary"]["vlans"]["users"]["id"], 20)
        self.assertEqual(resolved["interface"]["1/1/1"]["config"]["access_vlan"]["id"], 20)
        self.assertEqual(resolved["interface"]["1/2/1"]["type"], "lag_member")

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

    def test_parse_cisco_ios_wildcards_and_vlan_discovery(self) -> None:
        self.assertIn("cisco_ios", list_parsers())
        rules = load_vendor_rules(RULES_DIR / "cisco_ios.yml", catalog=self.catalog)
        parser = get_parser("cisco_ios")
        raw_cfg = (EXAMPLES_DIR / "raw_cisco_ios.cfg").read_text(encoding="utf-8")

        result = parser.parse(raw_cfg, rules=rules, catalog=self.catalog)
        model = result.device_model

        # Auto-discovered VLANs with names
        self.assertEqual(model["intermediary"]["vlans"]["mgmt"], {"id": 10, "name": "MANAGEMENT"})
        self.assertEqual(model["intermediary"]["vlans"]["printers_fl2"], {"id": 105, "name": "PRINTERS_FL2"})
        self.assertEqual(model["intermediary"]["vlans"]["corp_users"], {"id": 20, "name": "CORP_USERS"})

        # Access dot1x vs access static (with wildcard vlan) vs trunk (with wildcard native/allowed)
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(model["interface"]["1/1/2"]["vlan"], "printers_fl2")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "trunk")
        self.assertEqual(model["interface"]["1/1/24"]["native_vlan"], "wifi_ap_mgmt")
        self.assertEqual(model["interface"]["1/1/24"]["allowed_vlans"], ["corp_users", "wifi_ap_mgmt"])
        self.assertEqual(model["interface"]["1/1/48"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")

        # Port 1/1/2 still reports unmatched lines
        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("speed 100", result.unmatched[0].unmatched_lines)

        # Full resolution substitutes $vlan, $native_vlan, $allowed_vlans cleanly
        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["id"], 105)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["name"], "PRINTERS_FL2")
        self.assertEqual(resolved["interface"]["1/1/24"]["config"]["native_vlan"]["id"], 40)
        self.assertEqual(
            [v["id"] for v in resolved["interface"]["1/1/24"]["config"]["allowed_vlans"]],
            [20, 40],
        )
        self.assertEqual(resolved["intermediary"]["lags"]["lag_1"]["config"]["native_vlan"]["id"], 10)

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
        self.assertEqual(model["interface"]["1/1/24"]["native_vlan"], "wifi_ap_mgmt")
        self.assertEqual(model["interface"]["1/1/24"]["allowed_vlans"], ["corp_users", "wifi_ap_mgmt"])
        self.assertEqual(model["interface"]["1/1/48"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")

        # Port 1/1/2 has unmatched rate-limit line
        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("rate-limit broadcast 10 pps", result.unmatched[0].unmatched_lines)

        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["id"], 105)
        self.assertEqual(resolved["interface"]["1/1/24"]["config"]["native_vlan"]["id"], 40)
        self.assertEqual(
            [v["id"] for v in resolved["intermediary"]["lags"]["lag_1"]["config"]["allowed_vlans"]],
            [10, 20, 30, 40],
        )


if __name__ == "__main__":
    unittest.main()
