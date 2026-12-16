"""Vendor-independent network switch config parser and generic model compiler."""

from .loader import ProfileCatalog, load_profiles
from .resolver import resolve_device_config

__all__ = ["ProfileCatalog", "load_profiles", "resolve_device_config"]
