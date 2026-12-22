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
        self.assertEqual(model["intermediary"]["vlans"]["mgmt"], {"id": 10, "name": "MANAGEMENT"})
        self.assertEqual(model["intermediary"]["vlans"]["printers_dell"], {"id": 105, "name": "PRINTERS_DELL"})
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["ipv4"], "10.10.10.4/24")
        self.assertEqual(model["intermediary"]["svis"]["mgmt"]["gateway"], "10.10.10.1")

        # Gi1/0/1..24 -> 1/1/1..24 and Te1/0/1..2 -> 1/2/1..2 (no collision!)
        self.assertEqual(model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(model["interface"]["1/1/1"]["description"], "Desk 401")
        self.assertEqual(model["interface"]["1/1/2"]["profile"], "access_static")
        self.assertEqual(model["interface"]["1/1/2"]["vlan"], "printers_dell")
        self.assertEqual(model["interface"]["1/1/23"]["profile"], "unused")
        self.assertEqual(model["interface"]["1/1/24"]["profile"], "trunk")
        self.assertEqual(model["interface"]["1/1/24"]["native_vlan"], "wifi_ap_mgmt")
        self.assertEqual(model["interface"]["1/1/24"]["allowed_vlans"], ["corp_users", "wifi_ap_mgmt"])
        self.assertEqual(model["interface"]["1/2/1"]["lag"], "lag_1")
        self.assertEqual(model["interface"]["1/2/2"]["lag"], "lag_1")

        # Auto-created unused port-channels (2, 3) must be ignored
        self.assertEqual(list(model["intermediary"]["lags"].keys()), ["lag_1"])

        # Unmatched line on Gi1/0/2 reported cleanly
        self.assertEqual(len(result.unmatched), 1)
        self.assertIn("1/1/2", result.unmatched[0].target)
        self.assertIn("storm-control broadcast", result.unmatched[0].unmatched_lines)

        # Full resolution expands all wildcards cleanly
        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["id"], 105)
        self.assertEqual(resolved["intermediary"]["lags"]["lag_1"]["lacp"]["mode"], "active")
        self.assertEqual(
            [v["id"] for v in resolved["intermediary"]["lags"]["lag_1"]["config"]["allowed_vlans"]],
            [10, 20, 30, 40],
        )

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
        self.assertEqual(model["interface"]["1/1/24"]["native_vlan"], "wifi_ap_mgmt")
        self.assertEqual(model["interface"]["1/1/24"]["allowed_vlans"], ["corp_users", "wifi_ap_mgmt"])

        for lag_port in expected_lag_ports:
            self.assertEqual(model["interface"][lag_port]["lag"], expected_lag_key)

        self.assertEqual(len(result.unmatched), 1)
        self.assertTrue(
            any(expected_unmatched_substr in ln for ln in result.unmatched[0].unmatched_lines),
            f"Expected '{expected_unmatched_substr}' in {result.unmatched[0].unmatched_lines}",
        )

        # Full resolution succeeds for every vendor
        resolved = resolve_device_config(model, self.catalog)
        self.assertEqual(resolved["interface"]["1/1/2"]["config"]["access_vlan"]["id"], 105)
        self.assertEqual(resolved["interface"]["1/1/24"]["config"]["native_vlan"]["id"], 40)
        self.assertEqual(resolved["intermediary"]["lags"][expected_lag_key]["lacp"]["mode"], "active")

    def test_parse_aruba_procurve(self) -> None:
        self._assert_common_edge_switch(
            vendor="aruba_procurve",
            cfg_file="raw_aruba_procurve.cfg",
            expected_hostname="sw-procurve-2930f",
            expected_ip="10.10.10.5/24",
            expected_printer_label="printers_hp",
            expected_lag_key="lag_1",
            expected_lag_ports=("1/1/25", "1/1/26"),
            expected_unmatched_substr="speed-duplex 100-full",
        )

    def test_parse_juniper_junos(self) -> None:
        self._assert_common_edge_switch(
            vendor="juniper_junos",
            cfg_file="raw_juniper_junos.cfg",
            expected_hostname="sw-juniper-ex3400",
            expected_ip="10.10.10.6/24",
            expected_printer_label="printers_jnpr",
            expected_lag_key="lag_1",
            expected_lag_ports=("1/3/1", "1/3/2"),
            expected_unmatched_substr="ether-options speed 100m",
        )

    def test_parse_extreme_exos(self) -> None:
        self._assert_common_edge_switch(
            vendor="extreme_exos",
            cfg_file="raw_extreme_exos.cfg",
            expected_hostname="sw-extreme-x440",
            expected_ip="10.10.10.7/24",
            expected_printer_label="printers_ex",
            expected_lag_key="lag_25",
            expected_lag_ports=("1/1/25", "1/1/26"),
            expected_unmatched_substr="auto off speed 100 duplex full",
        )

    def test_parse_arista_eos(self) -> None:
        self._assert_common_edge_switch(
            vendor="arista_eos",
            cfg_file="raw_arista_eos.cfg",
            expected_hostname="sw-arista-720xp",
            expected_ip="10.10.10.8/24",
            expected_printer_label="printers_arista",
            expected_lag_key="lag_1",
            expected_lag_ports=("1/1/25", "1/1/26"),
            expected_unmatched_substr="speed forced 100full",
        )

    def test_parse_alcatel_aos(self) -> None:
        self._assert_common_edge_switch(
            vendor="alcatel_aos",
            cfg_file="raw_alcatel_aos.cfg",
            expected_hostname="sw-alcatel-os6860",
            expected_ip="10.10.10.9/24",
            expected_printer_label="printers_alu",
            expected_lag_key="lag_1",
            expected_lag_ports=("1/1/25", "1/1/26"),
            expected_unmatched_substr="speed 100",
        )


if __name__ == "__main__":
    unittest.main()
