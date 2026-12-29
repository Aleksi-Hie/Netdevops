"""Load plug-and-play YAML profiles from generic_config/ organized by layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .paths import resolve_asset_dir

VALID_LAYERS = ("global", "intermediary", "interface")


class ProfileLoadError(ValueError):
    """Raised when a profile file in generic_config/ is malformed."""


@dataclass
class ProfileCatalog:
    """In-memory catalog of all profiles loaded from generic_config/."""

    global_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)
    intermediary: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    interface_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)

    def get_intermediary(self, kind: str, label: str) -> dict[str, Any]:
        bucket = self.intermediary.get(kind, {})
        if label not in bucket:
            raise KeyError(
                f"Unknown {kind} label '{label}'. Available: {sorted(bucket.keys())}"
            )
        return bucket[label]

    def get_global_profile(self, label: str) -> dict[str, Any]:
        if label not in self.global_profiles:
            raise KeyError(
                f"Unknown global profile '{label}'. Available: {sorted(self.global_profiles.keys())}"
            )
        return self.global_profiles[label]

    def get_interface_profile(self, label: str) -> dict[str, Any]:
        if label not in self.interface_profiles:
            raise KeyError(
                f"Unknown interface profile '{label}'. Available: {sorted(self.interface_profiles.keys())}"
            )
        return self.interface_profiles[label]


def load_profiles(
    generic_config_dir: str | Path | None = None,
    project_dir: str | Path | None = None,
) -> ProfileCatalog:
    """Recursively load all .yml/.yaml profile files from generic_config/."""
    root = resolve_asset_dir(generic_config_dir, "generic_config", project_dir)
    if not root.exists():
        raise ProfileLoadError(f"generic_config directory not found: {root}")

    catalog = ProfileCatalog()
    files = sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix in {".yml", ".yaml"}
    )

    for path in files:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            raise ProfileLoadError(f"{path}: expected YAML mapping at root")

        layer = data.get("layer")
        if layer not in VALID_LAYERS:
            raise ProfileLoadError(
                f"{path}: missing or invalid 'layer' ({layer!r}); must be one of {VALID_LAYERS}"
            )

        if layer == "global":
            name = data.get("name")
            config = data.get("config")
            if not name or not isinstance(config, dict):
                raise ProfileLoadError(
                    f"{path}: global profile requires 'name' and 'config' mapping"
                )
            catalog.global_profiles[name] = dict(config)

        elif layer == "intermediary":
            kind = data.get("type")
            items = data.get("items")
            if not kind or not isinstance(items, dict):
                raise ProfileLoadError(
                    f"{path}: intermediary file requires 'type' and 'items' mapping"
                )
            bucket = catalog.intermediary.setdefault(kind, {})
            for label, cfg in items.items():
                if not isinstance(cfg, dict):
                    raise ProfileLoadError(
                        f"{path}: intermediary item '{label}' must be a mapping"
                    )
                bucket[str(label)] = dict(cfg)

        elif layer == "interface":
            name = data.get("name")
            config = data.get("config")
            if not name or not isinstance(config, dict):
                raise ProfileLoadError(
                    f"{path}: interface profile requires 'name' and 'config' mapping"
                )
            catalog.interface_profiles[name] = dict(config)

    return catalog
