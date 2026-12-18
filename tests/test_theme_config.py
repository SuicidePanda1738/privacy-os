"""Theme rendering and configuration validation."""

import copy
import json
import subprocess
import sys
import unittest

from tests import ROOT
from privacyos import config, theme


class Render(unittest.TestCase):
    TOKENS = {"colors.a": "#102030", "colors.b": "#FFFFFF", "size": 12, "ratio": 2.0}

    def test_plain_substitution(self):
        self.assertEqual(theme.render("x: {{ colors.a }}; h: {{size}}px", self.TOKENS),
                         "x: #102030; h: 12px")

    def test_whole_number_floats_print_as_integers(self):
        self.assertEqual(theme.render("{{ ratio }}", self.TOKENS), "2")

    def test_alpha_filter(self):
        self.assertEqual(theme.render("{{ colors.a | alpha(0.5) }}", self.TOKENS),
                         "rgba(16, 32, 48, 0.5)")

    def test_mix_filter_takes_a_token_argument(self):
        self.assertEqual(theme.render("{{ colors.a | mix(colors.b, 1) }}", self.TOKENS), "#FFFFFF")
        self.assertEqual(theme.render("{{ colors.a | mix(colors.b, 0) }}", self.TOKENS), "#102030")

    def test_unknown_token_is_an_error_with_a_line_number(self):
        with self.assertRaisesRegex(theme.ThemeError, r"t\.css:2: unknown theme token 'colors\.nope'"):
            theme.render("a\n{{ colors.nope }}", self.TOKENS, name="t.css")

    def test_unknown_filter_and_bad_values_are_errors(self):
        for template in ("{{ colors.a | shout }}", "{{ size | alpha(0.5) }}",
                         "{{ colors.a | alpha(2) }}", "{{ colors.a | mix(colors.b, 3) }}"):
            with self.assertRaises(theme.ThemeError, msg=template):
                theme.render(template, self.TOKENS)

    def test_flatten_indexes_lists(self):
        self.assertEqual(theme.flatten({"a": {"b": 1}, "p": ["x", "y"]}),
                         {"a.b": 1, "p.0": "x", "p.1": "y"})


class ShippedTheme(unittest.TestCase):
    def test_every_template_renders_with_the_shipped_theme(self):
        tokens = theme.flatten(config.load_theme())
        for template in sorted((ROOT / "themes").glob("*.in")):
            rendered = theme.render_file(template, tokens)
            self.assertNotIn("{{", rendered, template.name)

    def test_build_check_command_succeeds(self):
        result = subprocess.run([sys.executable, str(ROOT / "tools" / "build.py"), "--check"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_no_stylesheet_references_remote_resources(self):
        # The desktop must work offline: no web fonts, no remote images.
        for template in (ROOT / "themes").glob("*.in"):
            text = template.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", template.name)


class ThemeValidation(unittest.TestCase):
    def setUp(self):
        self.theme = config.read_yaml(ROOT / "config" / "theme.yaml")

    def test_shipped_theme_is_valid(self):
        config.validate_theme(self.theme)

    def test_bad_values_are_rejected(self):
        cases = [
            (("colors", "accent"), "blue"),
            (("colors", "accent"), "#FFF"),
            (("panel", "height_px"), 0),
            (("panel", "height_px"), True),
            (("wallpaper", "variant"), "sunset"),
            (("dock", "mode"), "floating"),
            (("typography", "ui_family"), ""),
            (("terminal", "palette"), ["#000000"] * 15),
        ]
        for path, value in cases:
            broken = copy.deepcopy(self.theme)
            node = broken
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.assertRaises(config.ConfigError, msg=f"{path}={value!r}"):
                config.validate_theme(broken)

    def test_missing_colour_is_rejected(self):
        del self.theme["colors"]["secure"]
        with self.assertRaises(config.ConfigError):
            config.validate_theme(self.theme)


class ConfigValidation(unittest.TestCase):
    def test_every_profile_loads(self):
        for profile in ("preview", "development", "production"):
            loaded = config.load_config(profile)
            self.assertEqual(loaded["profile"], profile)

    def test_overlays_merge_without_dropping_defaults(self):
        production = config.load_config("production")
        self.assertEqual(production["network"]["boot_mode"], "local")
        self.assertIn("maintenance", production["network"])           # from defaults
        self.assertFalse(production["network"]["automatic_updates"])   # from overlay

    def test_development_never_activates_on_install(self):
        development = config.load_config("development")
        self.assertFalse(development["network"]["activate_on_install"])
        self.assertFalse(development["privacy"]["apply_on_install"])
        self.assertEqual(development["network"]["boot_mode"], "none")

    def test_no_private_range_is_trusted_by_default(self):
        self.assertEqual(config.load_config("production")["network"]["approved_local_subnets"], [])

    def test_payload_capture_is_off_by_default(self):
        self.assertIs(config.load_config("production")["monitoring"]["capture_payloads"], False)

    def test_bad_values_are_rejected(self):
        base = config.load_config("preview")
        for path, value in ((("network", "boot_mode"), "open"),
                            (("network", "approved_local_subnets"), ["not-a-subnet"]),
                            (("mac_randomization", "wifi"), "sometimes"),
                            (("monitoring", "retention_days"), 0),
                            (("branding", "dbus_name"), "")):
            broken = copy.deepcopy(base)
            broken[path[0]][path[1]] = value
            with self.assertRaises(config.ConfigError, msg=f"{path}={value!r}"):
                config.validate_config(broken)

    def test_deep_merge_does_not_mutate_inputs(self):
        base, overlay = {"a": {"b": 1}}, {"a": {"c": 2}}
        merged = config.deep_merge(base, overlay)
        self.assertEqual(merged, {"a": {"b": 1, "c": 2}})
        self.assertEqual(base, {"a": {"b": 1}})


class Consistency(unittest.TestCase):
    """Identifiers that must agree across files."""

    def test_extension_uuid_matches_configuration(self):
        metadata = json.loads((ROOT / "gnome-extension" / "metadata.json").read_text())
        self.assertEqual(metadata["uuid"], config.load_config("preview")["branding"]["extension_uuid"])

    def test_extension_declares_only_the_verified_shell_version(self):
        metadata = json.loads((ROOT / "gnome-extension" / "metadata.json").read_text())
        self.assertEqual(metadata["shell-version"], ["50"])

    def test_dbus_contract_matches_configuration(self):
        branding = config.load_config("preview")["branding"]
        xml = (ROOT / "backend" / "dbus" / f"{branding['dbus_name']}.xml").read_text()
        self.assertIn(f'<interface name="{branding["dbus_name"]}">', xml)

    def test_frontends_only_call_methods_in_the_contract(self):
        import re
        branding = config.load_config("preview")["branding"]
        xml = (ROOT / "backend" / "dbus" / f"{branding['dbus_name']}.xml").read_text()
        declared = set(re.findall(r'<method name="(\w+)"', xml))
        used = set()
        for path in list((ROOT / "frontend").rglob("*.py")) + list((ROOT / "gnome-extension").rglob("*.js")):
            text = path.read_text(encoding="utf-8")
            used.update(re.findall(r"""backend\.call\(\s*["'](\w+)["']""", text))
            used.update(re.findall(r"""_policy\.call\(\s*["'](\w+)["']""", text))
            used.update(re.findall(r"""_run\(\s*["'](\w+)["']""", text))
        self.assertTrue(used, "no backend calls found — pattern out of date?")
        self.assertLessEqual(used, declared, f"undeclared methods: {used - declared}")


if __name__ == "__main__":
    unittest.main()


class OffWithoutQuotes(unittest.TestCase):
    """Found by an independent read of 0.4.0-alpha.9: YAML reads a bare `off` as "no". In
    the administrator's file that made `mac_randomization: {wifi: off}` a configuration
    error — the service does not start on one, and on a computer that blocks everything
    from the start nothing then lifts that."""

    def load(self, text):
        import tempfile
        from pathlib import Path
        from unittest import mock
        from privacyos import paths
        with tempfile.TemporaryDirectory() as scratch:
            local = Path(scratch) / "local.yaml"
            local.write_text(text)
            with mock.patch.object(paths, "SYSTEM_LOCAL_CONFIG", local), \
                    mock.patch.object(paths, "SYSTEM_INSTALLER_CONFIG", Path(scratch) / "installer.yaml"), \
                    mock.patch.object(paths, "user_config_dir", lambda: Path(scratch) / "user"):
                return config.load_config("development")

    def test_a_bare_off_for_a_kind_of_adapter_is_off(self):
        loaded = self.load("mac_randomization:\n  wifi: off\n  ethernet: off\n")
        self.assertEqual((loaded["mac_randomization"]["wifi"], loaded["mac_randomization"]["ethernet"]), ("off", "off"))

    def test_quoted_it_is_the_same(self):
        loaded = self.load("mac_randomization:\n  wifi: 'off'\n")
        self.assertEqual(loaded["mac_randomization"]["wifi"], "off")

    def test_a_bare_on_is_still_not_a_policy(self):
        with self.assertRaises(config.ConfigError):
            self.load("mac_randomization:\n  wifi: on\n")


class WindowButtons(unittest.TestCase):
    """Its owner, before the first full test: "add back in the ability to minimize and
    maximize windows". The first appearance had the close button alone."""

    def test_windows_can_be_minimised_and_maximised_as_shipped(self):
        shipped = config.read_yaml(ROOT / "config/theme.yaml")["gnome"]["button_layout"]
        left, _, right = shipped.partition(":")
        buttons = [name for name in (left + "," + right).split(",") if name]
        for wanted in ("minimize", "maximize", "close"):
            self.assertIn(wanted, buttons)

    def test_that_is_what_the_desktop_is_given(self):
        from privacyos import desktop_apply
        import inspect
        source = inspect.getsource(desktop_apply)
        self.assertIn('Setting(wm, "button-layout", _variant(gnome["button_layout"]))', source)

    def test_they_are_where_ubuntu_has_them(self):
        shipped = config.read_yaml(ROOT / "config/theme.yaml")["gnome"]["button_layout"]
        self.assertEqual(shipped, ":minimize,maximize,close")
