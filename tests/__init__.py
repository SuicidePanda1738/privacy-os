"""Unit tests. Run with: tests/run.sh   (or python3 -m unittest discover -s tests -t .)"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for entry in (ROOT / "lib", ROOT / "frontend", ROOT / "backend"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

# The tests are about the configuration that is shipped, not about this machine's. Its
# owner's own settings — /etc/privacy-os/local.yaml, ~/.config/privacy-os/local.yaml and
# theme.yaml — must not decide a test (found by a review: a test of the defaults would
# have failed on the very machine whose owner had followed the documentation).
import atexit  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402

_NOBODYS_CONFIG = tempfile.mkdtemp(prefix="privacy-os-tests-config-")
atexit.register(shutil.rmtree, _NOBODYS_CONFIG, ignore_errors=True)
os.environ["XDG_CONFIG_HOME"] = _NOBODYS_CONFIG
# Read when privacyos.paths is first imported — here, and in every program a test starts
# without an environment of its own (the installer's shell functions, the launchers).
os.environ["PRIVACY_OS_TEST_ETC"] = os.path.join(_NOBODYS_CONFIG, "no-system-configuration")

from privacyos import paths as _paths  # noqa: E402

# Root does not honour that variable, on purpose. The only tests that run as root are the
# lab's, as root of a throw-away namespace in which /etc/privacy-os is an empty private
# directory (tests/netns/enter.sh).
assert os.geteuid() == 0 or not str(_paths.SYSTEM_ETC).startswith("/etc"), \
    "privacyos.paths was imported before tests/__init__.py"
