"""A process running as root reads system configuration only.

The policy service runs as root inside a sandbox in which /root is not
readable. Per-user overrides belong to desktop users; root's are never
consulted (found on the first real start of the service: it crashed on
/root/.config/privacy-os/local.yaml).
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos import config


class RootReadsSystemConfigurationOnly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        override = self.home / ".config/privacy-os/local.yaml"
        override.parent.mkdir(parents=True)
        override.write_text("network:\n  boot_mode: silent\n")
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.home),
                                               "XDG_CONFIG_HOME": str(self.home / ".config")})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_desktop_user_gets_their_own_override(self):
        self.assertEqual(config.load_config("development")["network"]["boot_mode"], "silent")

    def test_root_does_not(self):
        with mock.patch("os.geteuid", return_value=0):
            self.assertEqual(config.load_config("development")["network"]["boot_mode"], "none")

    def test_an_unreadable_home_does_not_stop_a_root_process(self):
        locked = self.home / ".config"
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)
        with mock.patch("os.geteuid", return_value=0):
            self.assertEqual(config.load_config("development")["profile"], "development")


if __name__ == "__main__":
    unittest.main()
