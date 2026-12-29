"""Central asset path resolution and safe identifier/containment helpers."""

from __future__ import annotations

import os
from pathlib import Path
import re

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def validate_safe_identifier(name: str, label: str = "identifier") -> str:
    """Validate that a vendor/profile/rule name contains only safe path characters."""
    if not isinstance(name, str) or not _SAFE_IDENT_RE.match(name):
        raise ValueError(
            f"Invalid {label} {name!r}: must match ^[A-Za-z0-9_-]+$"
        )
    return name


def ensure_within_dir(path: Path, base: Path, label: str = "path") -> Path:
    """Verify that a resolved path stays within its expected base directory."""
    resolved_base = base.resolve()
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_base):
        raise ValueError(
            f"Resolved {label} '{resolved_path}' escapes base directory '{resolved_base}'"
        )
    return resolved_path


def write_text_private(path: Path, content: str) -> None:
    """Write text to a file, applying owner-only permissions (0o600) on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)


def find_repo_root() -> Path:
    """Locate the netdevops repository root containing generic_config/."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "generic_config").is_dir():
            return parent
    return Path.cwd()


def resolve_asset_dir(
    explicit: str | Path | None,
    subdir: str,
    project_dir: str | Path | None = None,
) -> Path:
    """Resolve an asset directory (generic_config, parser_rules, vendor_templates).

    Search priority:
    1. explicit path argument
    2. project_dir / subdir
    3. $NETDEVOPS_HOME / subdir
    4. cwd / subdir (if it exists)
    5. repo_root / subdir
    """
    if explicit is not None:
        return Path(explicit)
    if project_dir is not None:
        return Path(project_dir) / subdir
    env_home = os.environ.get("NETDEVOPS_HOME")
    if env_home:
        return Path(env_home) / subdir
    cwd_candidate = Path.cwd() / subdir
    if cwd_candidate.is_dir():
        return cwd_candidate
    return find_repo_root() / subdir


def resolve_rules_file(
    vendor: str,
    explicit: str | Path | None = None,
    project_dir: str | Path | None = None,
) -> Path:
    """Resolve the parser_rules/<vendor>.yml path with containment checks."""
    if explicit is not None:
        return Path(explicit)
    validate_safe_identifier(vendor, label="vendor")
    rules_dir = resolve_asset_dir(None, "parser_rules", project_dir)
    candidate = rules_dir / f"{vendor}.yml"
    return ensure_within_dir(candidate, rules_dir, label="rules file")
