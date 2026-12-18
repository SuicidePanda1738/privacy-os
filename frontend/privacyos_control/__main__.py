import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in (ROOT / "frontend", ROOT / "lib"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from privacyos_control.app import main  # noqa: E402

raise SystemExit(main(sys.argv))
