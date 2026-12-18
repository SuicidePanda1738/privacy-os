#!/usr/bin/env python3
"""Apply or restore the per-user Privacy OS desktop configuration.

    tools/desktop-apply.py apply   [--dry-run] [--build DIR]
    tools/desktop-apply.py restore [--dry-run]
    tools/desktop-apply.py status

Must run as the desktop user (never with sudo).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from privacyos.desktop_apply import main  # noqa: E402

raise SystemExit(main())
