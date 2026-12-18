"""The service's decisions on disk, so a restart of the service forgets nothing.

The file lives in the service's runtime directory (/run/privacy-os, a tmpfs):
it survives an upgrade or a crash of the service, and is gone after a reboot,
when the configured boot mode applies again. It is written by root, readable
by root, and its content is validated by the engine like any outside request
before it is used.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


class StateFile:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def load(self) -> dict | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            print(f"saved state at {self.path} is unreadable and ignored: {exc}", file=sys.stderr)
            return None
        return data if isinstance(data, dict) else None

    def save(self, state: dict) -> bool:
        temporary = self.path.with_suffix(".tmp")
        try:
            self.path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
                handle.write("\n")
            os.replace(temporary, self.path)
            return True
        except OSError as exc:
            print(f"could not save state to {self.path}: {exc}", file=sys.stderr)
            return False

    def clear(self) -> None:
        try:
            self.path.unlink()
        except OSError:
            pass


def resume(engine, statefile: StateFile) -> tuple[bool, str]:
    """Hand saved decisions to the engine and keep the file current from now on.

    Returns whether an earlier run's state was taken over, and a line for the
    log. Damaged state is not used; the caller then falls back to the
    configured start-up behaviour.
    """
    from privacyos.policy.engine import EngineError

    saved = statefile.load()
    resumed, message = False, "no saved state"
    if saved is not None:
        try:
            engine.import_state(saved)
            resumed, message = True, f"resumed saved state: mode {engine.mode}"
            if engine.mode != "none" and getattr(engine, "error", ""):
                message += f" — with an error, so not verified as enforced: {engine.error}"
        except EngineError as exc:
            message = f"saved state not used: {exc}"
        except Exception as exc:               # a shape nobody foresaw: start without it, never crash
            message = f"saved state not used: it could not be read ({type(exc).__name__}: {exc})"
    engine.on_change(lambda: statefile.save(engine.export_state()))
    return resumed, message
