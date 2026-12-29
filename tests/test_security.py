"""Security regression tests for CLI guardrails, path containment, NAC fail-closed, and secret hygiene."""

import importlib.util
from pathlib import Path
import unittest

import yaml

from netdevops.loader import load_profiles
from netdevops.matcher import load_vendor_rules
from netdevops.parsers import get_parser
from netdevops.parsers.base import expand_bounded_range, redact_sensitive_line
from netdevops.paths import resolve_rules_file, validate_safe_identifier
from netdevops.renderer import RenderError, _render_lines, render_device_sections
from netdevops.validator import validate_device_model

ROOT = Path(__file__).resolve().parent.parent
GENERIC_DIR = ROOT / "generic_config"
RULES_DIR = ROOT / "parser_rules"
TEMPLATES_DIR = ROOT / "vendor_templates"
ANSIBLE_DIR = ROOT / "ansible"


def _load_ansible_module(name: str):
    path = ANSIBLE_DIR / "library" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class TestSecurityHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_profiles(GENERIC_DIR)

    def test_rejects_cli_newline_and_question_mark_in_validator_and_renderer(self) -> None:
        malicious = {
            "global": {"hostname": "sw1\nusername rogue", "profile": "access_switch"},
            "intermediary": {
                "vlans": {"users": {"id": 20, "name": "USERS\nexit"}},
                "svis": {"users": {"vlan": "users", "ipv4": "999.999.999.999/99", "gateway": "not_an_ip"}},
                "lags": {},
            },
            "interface": {
                "1/1/1": {"profile": "access_dot1x", "description": "Desk 1\nno aaa authentication"},
                "1/1/2": {"profile": "access_dot1x", "description": "Help?Trigger"},
            },
        }
        errors = validate_device_model(malicious, self.catalog, target_vendor="aruba_cx")
        joined = "\n".join(errors)
        self.assertIn("global.hostname", joined)
        self.assertIn("intermediary.vlans.users.name", joined)
        self.assertIn("invalid IPv4 CIDR", joined)
        self.assertIn("invalid IPv4 address", joined)
        self.assertIn("interface.1/1/1.description", joined)
        self.assertIn("interface.1/1/2.description", joined)

        # Defense-in-depth: renderer also refuses newlines directly
        bad_render_model = {
            "global": {"hostname": "sw1", "profile": "access_switch"},
            "intermediary": {"vlans": {}, "svis": {}, "lags": {}},
            "interface": {
                "1/1/1": {"profile": "access_dot1x", "description": "Line1\nLine2"}
            },
        }
        with self.assertRaises(RenderError):
            render_device_sections(bad_render_model, "aruba_cx", self.catalog)

    def test_validator_rejects_out_of_range_vlan_id(self) -> None:
        bad = {
            "global": {"hostname": "sw1", "profile": "access_switch"},
            "intermediary": {"vlans": {"bad": {"id": 5000, "name": "TOO_HIGH"}}, "svis": {}, "lags": {}},
            "interface": {},
        }
        errors = validate_device_model(bad, self.catalog)
        self.assertTrue(any("1..4094" in e for e in errors))

    def test_path_traversal_blocked_on_vendor_and_profile(self) -> None:
        with self.assertRaises(ValueError):
            validate_safe_identifier("../etc/passwd", label="vendor")
        with self.assertRaises(ValueError):
            resolve_rules_file("../../secret")

        valid_model = {
            "global": {"hostname": "sw1", "profile": "access_switch"},
            "intermediary": {"vlans": {}, "svis": {}, "lags": {}},
            "interface": {"1/1/1": {"profile": "access_dot1x", "description": "Ok"}},
        }
        with self.assertRaises(RenderError):
            render_device_sections(valid_model, "../aruba_cx", self.catalog)

    def test_flat_placeholder_substitution_blocks_format_attribute_traversal(self) -> None:
        # Python str.format would evaluate {hostname.__class__}; flat regex must ignore it
        out = _render_lines(
            ["hostname {hostname}", "literal {hostname.__class__}"],
            {"hostname": "sw-safe"},
        )
        self.assertEqual(out, ["hostname sw-safe", "literal {hostname.__class__}"])

    def test_bounded_range_expansion_prevents_dos_and_malformed_ranges(self) -> None:
        self.assertEqual(expand_bounded_range(1, 999999999, 1, 4094), [])
        self.assertEqual(expand_bounded_range(100, 10, 1, 4094), [])
        self.assertEqual(expand_bounded_range(10, 12, 1, 4094), [10, 11, 12])

        # Malformed Cisco VLAN range (10--20 and huge 1-999999999) must not crash
        rules = load_vendor_rules(RULES_DIR / "cisco_ios.yml", catalog=self.catalog)
        cfg = "hostname sw-dos\nvlan 1-999999999,10--20,20\n name CORP\n"
        result = get_parser("cisco_ios").parse(cfg, rules=rules, catalog=self.catalog)
        self.assertEqual(list(result.device_model["intermediary"]["vlans"].keys()), ["corp"])
        self.assertEqual(result.device_model["intermediary"]["vlans"]["corp"]["id"], 20)

    def test_fail_closed_nac_prevents_silent_downgrade_and_supports_1x_fallback(self) -> None:
        # 1. Aruba CX port with port-access policy (no dot1x enable) must NOT downgrade to access_static
        aruba_rules = load_vendor_rules(RULES_DIR / "aruba_cx.yml", catalog=self.catalog)
        aruba_cfg = """\
hostname sw-nac-aruba
vlan 105
    name PRINTERS
interface 1/1/1
    vlan access 105
    port-access onboarding-method concurrent enable
"""
        res_null = get_parser("aruba_cx").parse(
            aruba_cfg, rules=aruba_rules, catalog=self.catalog
        )
        self.assertIsNone(res_null.device_model["interface"]["1/1/1"]["profile"])
        self.assertEqual(len(res_null.unmatched), 1)

        # Switching on default_profile_on_unmatched="access_dot1x" assigns 1x port cleanly
        res_1x = get_parser("aruba_cx").parse(
            aruba_cfg,
            rules=aruba_rules,
            catalog=self.catalog,
            default_profile_on_unmatched="access_dot1x",
        )
        self.assertEqual(res_1x.device_model["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(res_1x.unmatched[0].matched_profile, "fallback:access_dot1x")
        self.assertEqual(
            validate_device_model(res_1x.device_model, self.catalog, target_vendor="aruba_cx"),
            [],
        )

        # 2. Cisco IOS port with 'source template DOT1X_USER' or 'switchport port-security' must NOT downgrade to access_static
        cisco_rules = load_vendor_rules(RULES_DIR / "cisco_ios.yml", catalog=self.catalog)
        cisco_cfg = """\
hostname sw-nac-cisco
vlan 105
 name PRINTERS
interface GigabitEthernet1/0/1
 switchport mode access
 switchport access vlan 105
 source template DOT1X_USER
interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 105
 switchport port-security
"""
        c_res = get_parser("cisco_ios").parse(
            cisco_cfg, rules=cisco_rules, catalog=self.catalog
        )
        self.assertIsNone(c_res.device_model["interface"]["1/1/1"]["profile"])
        self.assertIsNone(c_res.device_model["interface"]["1/1/2"]["profile"])

        # And via Ansible netdevops_parse module with default_profile_on_unmatched="access_dot1x"
        mod_parse = _load_ansible_module("netdevops_parse")
        a_res = mod_parse.run_parse(
            {
                "vendor": "cisco_ios",
                "config_text": cisco_cfg,
                "default_profile_on_unmatched": "access_dot1x",
            }
        )
        self.assertEqual(a_res["device_model"]["interface"]["1/1/1"]["profile"], "access_dot1x")
        self.assertEqual(a_res["device_model"]["interface"]["1/1/2"]["profile"], "access_dot1x")
        self.assertEqual(a_res["unmatched_count"], 2)

        # 3. Verify no target vendor renders MAC authentication on access_dot1x ports
        for target in ("aruba_cx", "cisco_ios", "arista_eos"):
            rendered = render_device_sections(res_1x.device_model, target, self.catalog)
            lower_cfg = rendered.config_text.lower()
            self.assertNotIn("mac-auth", lower_cfg)
            self.assertNotIn("mac based", lower_cfg)
            self.assertNotIn("\n mab", lower_cfg)

    def test_sensitive_unmatched_lines_redacted(self) -> None:
        self.assertEqual(
            redact_sensitive_line("mka policy pre-shared-key 0123456789ABCDEF"),
            "mka policy pre-shared-key [REDACTED]",
        )
        self.assertEqual(
            redact_sensitive_line("ip ospf message-digest-key 1 md5 SuperSecret123"),
            "ip ospf message-digest-key [REDACTED]",
        )
        self.assertEqual(
            redact_sensitive_line("speed 100"),
            "speed 100",
        )

    def test_ansible_no_log_and_stage_assert_present(self) -> None:
        pull_tasks = yaml.safe_load(
            (ANSIBLE_DIR / "roles" / "interface_migration" / "tasks" / "pull_and_parse.yml").read_text(encoding="utf-8")
        )
        cli_task = next(t for t in pull_tasks if "ansible.netcommon.cli_command" in t)
        parse_task = next(t for t in pull_tasks if "netdevops_parse" in t)
        self.assertTrue(cli_task.get("no_log"))
        self.assertTrue(parse_task.get("no_log"))

        main_tasks = yaml.safe_load(
            (ANSIBLE_DIR / "roles" / "interface_migration" / "tasks" / "main.yml").read_text(encoding="utf-8")
        )
        self.assertTrue(any("ansible.builtin.assert" in t for t in main_tasks))

        parse_src = (ANSIBLE_DIR / "library" / "netdevops_parse.py").read_text(encoding="utf-8")
        self.assertIn('"no_log": True', parse_src)


if __name__ == "__main__":
    unittest.main()
