# Generic Network Device Data Model

A vendor-independent, Ansible-friendly YAML data model for representing a single network switch's state during EOL-to-replacement migrations.

## Architecture: Three Layers

Both the **reusable profile library** (`generic_config/`) and the **per-device state file** follow the same three-layer hierarchy. This ensures target vendor configurations can always be built in dependency order:

1. **`global`** — Minimal device-level identity and role (AAA, NTP, etc. are managed outside this model).
2. **`intermediary`** — Reusable and assignable building blocks that must exist before interfaces reference them (`vlans`, `svis`, `lags`, `stp_profiles`, `poe_profiles`, `lacp_profiles`, `dot1x_profiles`).
3. **`interface`** — Standardized port profiles and per-port assignments.

---

## Plug-and-Play Profile Library (`generic_config/`)

Profiles live as plain YAML files under `generic_config/`, organized by layer:

```text
generic_config/
├── global/            # layer: global       (one file per device profile)
├── intermediary/      # layer: intermediary (reusable attribute & VLAN catalogs)
└── interface/         # layer: interface    (one file per standardized port profile)
```

Every file in `generic_config/` declares its `layer` (`global`, `intermediary`, or `interface`) and `type`.

### Adding or Editing a Profile
- **New interface profile**: Drop a new `.yml` file into `generic_config/interface/` with `layer: interface`, `type: interface_profile`, a unique `name`, and `config` referencing existing intermediary labels.
- **New VLAN or attribute label**: Add an entry under `items:` in the relevant `generic_config/intermediary/*.yml` file (or drop an additional `.yml` file with the same `layer` and `type`).

---

## Device State Model (Per Switch)

Each switch is represented by a single YAML file (see `examples/sw-access-floor2.yml`) with three top-level keys:

### 1. `global`
| Field | Type | Description |
| :--- | :--- | :--- |
| `hostname` | string | Device hostname |
| `profile` | string | Label of a `global` profile from `generic_config/global/` |

### 2. `intermediary`
- **`vlans`**: List of VLAN labels (defined in `generic_config/intermediary/vlans.yml`) active on this switch.
- **`svis`**: Map of logical SVI labels → `{ vlan, description, enabled, ipv4, gateway }`. Only SVIs are modeled for Layer 3.
- **`lags`**: Map of logical LAG labels → `{ id, description, lacp, profile }`. LAGs do **not** declare members; membership is assigned on the interfaces.

### 3. `interface`
- Keyed by 1-based physical coordinates `"stack/slot/port"` (e.g., `"1/1/1"` = first stack, first slot, first port).
- Each interface contains **only**:
  - `description`: string
  - `profile`: label of an approved `interface_profile` **OR** `lag`: label of a LAG defined in `intermediary.lags` (mutually exclusive).

---

## Downstream Workflow (Future Phases)

1. **EOL Config Parser**: Reads a raw legacy running-config, applies user-defined matching rules to map each interface to an approved `generic_config/interface/` profile (or `lag`), normalizes port numbers to 1-based `"stack/slot/port"`, and outputs the device state YAML.
2. **Vendor Converter / Ansible**: Loads `generic_config/` + the device state YAML and renders vendor-specific configuration in strict layer order: `global` → `intermediary` → `interface`.
