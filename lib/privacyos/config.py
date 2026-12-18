"""Configuration loading and validation.

Order (later overrides earlier):
    config/defaults.yaml → config/<profile>.yaml → /etc/privacy-os/installer.yaml
    (what ./install.sh --enforce-from-boot set) → /etc/privacy-os/local.yaml
    → $XDG_CONFIG_HOME/privacy-os/local.yaml

The theme is separate (config/theme.yaml, overridable by
$XDG_CONFIG_HOME/privacy-os/theme.yaml) so appearance changes never touch
network configuration.
"""

from __future__ import annotations

import os
import copy
import re
from pathlib import Path
from typing import Any

import yaml

from . import paths


class ConfigError(Exception):
    """A configuration file is missing, unreadable or invalid."""


def deep_merge(base: dict, overlay: dict) -> dict:
    """Return base with overlay merged in. Mappings merge, everything else replaces."""
    result = copy.deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def read_yaml(path: Path, *, required: bool = True) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except FileNotFoundError:
        if required:
            raise ConfigError(f"missing configuration file: {path}") from None
        return {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def load_config(profile: str | None = None, installer: dict | None = None) -> dict:
    """Effective configuration for a profile (default: the installed one).

    installer: used in place of the installer's own file (/etc/privacy-os/installer.yaml)
    — to ask what the configuration would be if that file said this, or ({}) were not there.
    """
    config = read_yaml(paths.CONFIG_DIR / "defaults.yaml")
    profile = profile or paths.current_profile() or config.get("profile", "preview")
    if profile not in paths.PROFILES:
        raise ConfigError(f"unknown profile: {profile}")
    if profile != "preview":
        config = deep_merge(config, read_yaml(paths.CONFIG_DIR / f"{profile}.yaml"))
    config["profile"] = profile
    # Root reads system configuration only. Per-user overrides belong to desktop
    # users; root's home is not even readable inside the policy service's sandbox.
    overrides = [paths.SYSTEM_INSTALLER_CONFIG, paths.SYSTEM_LOCAL_CONFIG]
    if os.geteuid() != 0:
        overrides.append(paths.user_config_dir() / "local.yaml")
    for local in overrides:
        if installer is not None and local == paths.SYSTEM_INSTALLER_CONFIG:
            config = deep_merge(config, installer)
        else:
            config = deep_merge(config, read_yaml(local, required=False))
    validate_config(config)
    return config


def load_services() -> dict:
    return read_yaml(paths.CONFIG_DIR / "services.yaml")


def load_applications() -> dict:
    return read_yaml(paths.CONFIG_DIR / "applications.yaml")


def load_theme() -> dict:
    theme = read_yaml(paths.CONFIG_DIR / "theme.yaml")
    theme = deep_merge(theme, read_yaml(paths.user_config_dir() / "theme.yaml", required=False))
    validate_theme(theme)
    return theme


# ── validation ────────────────────────────────────────────────────────────

_HEX = re.compile(r"^#[0-9A-Fa-f]{6}\Z")
_BOOT_MODES = {"none", "silent", "local", "controlled", "vpn"}
_MAC_MODES = {"per-connection", "per-boot", "random", "off"}
_WALLPAPERS = {"grid", "crosses", "plain"}
_DOCK_MODES = {"hidden", "autohide", "fixed"}

REQUIRED_COLORS = (
    "desktop_bg", "panel_bg", "app_bg", "surface", "surface_raised", "border",
    "text", "text_muted", "text_faint", "accent", "accent_fg",
    "secure", "warning", "error",
)


def _get(mapping: dict, dotted: str) -> Any:
    node: Any = mapping
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            raise ConfigError(f"missing configuration key: {dotted}")
        node = node[part]
    return node


def _positive(mapping: dict, dotted: str) -> None:
    value = _get(mapping, dotted)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ConfigError(f"{dotted} must be a positive number, got {value!r}")


def validate_config(config: dict) -> None:
    for key in ("branding.name", "branding.app_id", "branding.dbus_name",
                "branding.dbus_path", "branding.extension_uuid"):
        if not isinstance(_get(config, key), str) or not _get(config, key):
            raise ConfigError(f"{key} must be a non-empty string")
    if _get(config, "network.boot_mode") not in _BOOT_MODES:
        raise ConfigError(f"network.boot_mode must be one of {sorted(_BOOT_MODES)}")
    if not isinstance(_get(config, "network.permissions_persist_across_reboot"), bool):
        raise ConfigError("network.permissions_persist_across_reboot must be true or false")
    subnets = _get(config, "network.approved_local_subnets")
    if not isinstance(subnets, list):
        raise ConfigError("network.approved_local_subnets must be a list")
    import ipaddress
    for subnet in subnets:
        try:
            ipaddress.ip_network(str(subnet), strict=False)
        except ValueError as exc:
            raise ConfigError(f"network.approved_local_subnets: {exc}") from exc
    for key in ("mac_randomization.wifi", "mac_randomization.ethernet"):
        # YAML reads a bare `off` as "no". Here it can only mean the policy of that name;
        # as an error it would keep the policy service from starting.
        section = config.get("mac_randomization")
        if isinstance(section, dict) and section.get(key.rpartition(".")[2]) is False:
            section[key.rpartition(".")[2]] = "off"
        if _get(config, key) not in _MAC_MODES:
            raise ConfigError(f"{key} must be one of {sorted(_MAC_MODES)}")
    presets = _get(config, "network.maintenance.presets_minutes")
    if not isinstance(presets, list) or not all(
            isinstance(p, int) and not isinstance(p, bool) and p > 0 for p in presets):
        raise ConfigError("network.maintenance.presets_minutes must be positive integers")
    _positive(config, "monitoring.retention_days")
    _positive(config, "monitoring.max_database_mb")
    if _get(config, "monitoring.capture_payloads") not in (True, False):
        raise ConfigError("monitoring.capture_payloads must be a boolean")


def validate_theme(theme: dict) -> None:
    colors = _get(theme, "colors")
    for name in REQUIRED_COLORS:
        value = colors.get(name)
        if not isinstance(value, str) or not _HEX.match(value):
            raise ConfigError(f"colors.{name} must be a #RRGGBB colour, got {value!r}")
    for key in ("typography.ui_family", "typography.mono_family"):
        if not isinstance(_get(theme, key), str) or not _get(theme, key).strip():
            raise ConfigError(f"{key} must be a font family name")
    for key in ("typography.ui_size_pt", "typography.mono_size_pt",
                "typography.panel_size_px", "typography.small_px",
                "typography.body_px", "typography.heading_px",
                "panel.height_px", "icons.panel_px", "icons.menu_px",
                "icons.sidebar_px", "spacing.unit_px", "spacing.row_px",
                "spacing.page_px", "wallpaper.width", "wallpaper.height",
                "dock.icon_px", "desktop.workspaces.count"):
        _positive(theme, key)
    for key in ("radius.control_px", "radius.surface_px", "radius.window_px",
                "animation.transition_ms", "panel.item_hpadding_px",
                "panel.label_letter_spacing_px", "desktop.tiling_gap_px"):
        value = _get(theme, key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ConfigError(f"{key} must be zero or a positive number")
    if _get(theme, "wallpaper.variant") not in _WALLPAPERS:
        raise ConfigError(f"wallpaper.variant must be one of {sorted(_WALLPAPERS)}")
    if _get(theme, "dock.mode") not in _DOCK_MODES:
        raise ConfigError(f"dock.mode must be one of {sorted(_DOCK_MODES)}")
    terminal = _get(theme, "terminal")
    for key in ("background", "foreground", "cursor"):
        if not _HEX.match(str(terminal.get(key, ""))):
            raise ConfigError(f"terminal.{key} must be a #RRGGBB colour")
    palette = terminal.get("palette")
    if not isinstance(palette, list) or len(palette) != 16 or not all(
            isinstance(c, str) and _HEX.match(c) for c in palette):
        raise ConfigError("terminal.palette must list exactly 16 #RRGGBB colours")
