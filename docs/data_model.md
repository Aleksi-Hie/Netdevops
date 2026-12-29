# Generic Network Device Data Model & Migration Architecture

A vendor-independent, offline, Ansible-friendly YAML data model and conversion pipeline for migrating EOL edge switches to replacement hardware.

---

## Architecture Overview

```text
EOL Switch Config (8 supported OSes)
        │  netdevops parse  /  Ansible: netdevops_parse
        ▼
Middleman Generic Device YAML  (human-readable, editable, validated)
        │  netdevops validate  /  Ansible: netdevops_validate
        ▼
Replacement Switch Config (commands list & text for Aruba CX, Cisco IOS, Arista EOS)
        │  netdevops render  /  Ansible: netdevops_render
        ▼
Existing Ansible Playbook (pushes rendered command list alongside AAA/NTP/global config)
```

---

## Three-Layer Hierarchy

Both the reusable profile catalog (`generic_config/`) and every per-device middleman YAML file follow the exact same 3-layer dependency order:

1. **`global`** — Device identity and role (`hostname`, `profile`). Optional when integrating into an existing playbook that already pushes global configuration.
2. **`intermediary`** — Assignable building blocks created before interfaces reference them:
   - `vlans`: Auto-discovered `{ label: { id, name } }` directly from the EOL running-config (or guideline catalog labels).
   - `svis`: Management / L3 SVI interfaces only (`vlan`, `description`, `enabled`, `ipv4`, `gateway`).
   - `lags`: Link aggregates (`id`, `description`, `lacp`, `profile`, optional wildcard VLANs). LAGs never list members; membership is assigned on the physical interfaces.
   - Attribute profiles in `generic_config/intermediary/`: `stp_profiles`, `poe_profiles`, `lacp_profiles`, `dot1x_profiles`, `vlans`.
3. **`interface`** — Keyed by 1-based physical coordinates `"stack/slot/port"` (e.g., `"1/1/1"` = first stack, first slot, first port). Each port specifies:
   - `description`: string
   - `profile`: one of the approved `generic_config/interface/` profiles **OR** `lag`: a label from `intermediary.lags` (mutually exclusive)
   - Wildcard parameters when required by the profile (`vlan` for `access_static`, `native_vlan` / `allowed_vlans` for `trunk`, optional `vlan` for `unused`).

---

## Plug-and-Play Directories

| Directory | Purpose | How to Extend |
| :--- | :--- | :--- |
| `generic_config/` | Reusable 3-layer profiles (`global/`, `intermediary/`, `interface/`). Supports required (`$vlan`) and optional (`$vlan?`) wildcards. | Drop a new `.yml` file with `layer:` and `name:` / `items:`. |
| `parser_rules/` | User-defined regex matching rules (`match_all`, `match_any`, `match_none`, `consume`) mapping vendor lines to generic profiles and reporting any unmatched lines. | Edit `<vendor>.yml` or add rules for new profiles. |
| `vendor_templates/` | Target replacement vendor snippets (`vendor.yml` + `profiles/<profile>.yml`). Currently ships with `aruba_cx`, `cisco_ios`, `arista_eos`. | Edit a profile `.yml` snippet or add a new `<vendor>/` folder. |
| `ansible/` | Drop-in custom modules (`netdevops_parse`, `netdevops_validate`, `netdevops_render`), `interface_migration` role, and example integration playbook. | Point `library` / `roles_path` at `ansible/` and `include_role`. |

> **Note on Examples**: All VLAN IDs, names, IPs, and sample configs under `examples/` and `generic_config/intermediary/vlans.yml` are **reference guidelines** showing how the structure works. In real deployments, VLANs and names are auto-discovered straight from the EOL switch config.

---

## Supported Vendors

* **Source (EOL → Generic Model)**: `alcatel_aos`, `arista_eos`, `aruba_cx`, `aruba_procurve`, `cisco_ios`, `dell_os6`, `extreme_exos`, `juniper_junos`
* **Target (Generic Model → New Config)**: `aruba_cx`, `cisco_ios`, `arista_eos`

---

## CLI Quick Reference

```powershell
# 1. Parse raw EOL config -> human-editable middleman YAML + unmatched lines report
netdevops parse --vendor dell_os6 --config examples\raw_dell_n2024p.cfg --output devices\sw1.yml

# 2. Validate middleman YAML after human review/edits
netdevops validate --device devices\sw1.yml --target aruba_cx

# 3. Render target switch config (use --no-global --no-svis when existing playbook owns global config)
netdevops render --device devices\sw1.yml --target aruba_cx --no-global --no-svis

# One-shot conversion (parse + render)
netdevops convert --from dell_os6 --to aruba_cx --config examples\raw_dell_n2024p.cfg
```
