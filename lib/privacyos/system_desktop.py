"""The desktop for every user of the machine.

The per-user installation (./install.sh --desktop) writes into one home
directory. A system that is installed for good, or turned into an image,
needs the same desktop for whoever logs in later:

    files      application, shell extension, menu entry, icon, wallpapers
               under /usr — root-owned copies
    defaults   a system dconf database with the desktop settings, read after
               each user's own settings, so a user's choice always wins
    skeleton   the stylesheet import for the home directory of new accounts

stage() copies into a destination root ("/" on a real system, a scratch
directory in tests and when building an image) and records exactly what it
created or changed; remove() undoes exactly that. Settings that belong to one
user — terminal profiles, for instance — are not part of the defaults.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import sys
from pathlib import Path

import gi
gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

from . import config, paths  # noqa: E402

DATABASE = "privacy-os"
# A copy of its own, apart from the network backend's /usr/lib/privacy-os: each
# part can then be installed and removed without touching the other's files.
LIBDIR = "usr/lib/privacy-os-desktop"
MANIFEST = "var/lib/privacy-os/system-desktop.json"
IMPORT_LINE = '@import url("privacy-os.css");'
# What the application needs next to its own code (the same layout as the source tree).
_TREES = ("lib", "frontend", "config", "themes", "icons", "tools")
_BUILD_PARTS = ("icons", "theme", "wallpapers")
_COMMANDS = ("privacy-os-control", "privacy-os-check", "privacy-os-web", "privacy-os-private")


def profile_text(existing: str | None) -> str:
    """The dconf profile: the user's own database first, ours after whatever is there."""
    lines = [line for line in (existing or "user-db:user\n").splitlines() if line.strip()]
    ours = f"system-db:{DATABASE}"
    if ours not in lines:
        lines.append(ours)
    return "\n".join(lines) + "\n"


def keyfile(theme: dict, cfg: dict) -> str:
    """Desktop settings as a dconf keyfile. Nothing bound to one user's objects."""
    from . import desktop_apply
    wallpaper = Path("/usr/share/backgrounds/privacy-os") / f"privacy-os-{theme['wallpaper']['variant']}.png"
    source = Gio.SettingsSchemaSource.get_default()
    sections: dict[str, dict[str, str]] = {}
    for setting in desktop_apply.build_plan(theme, cfg, wallpaper):
        if setting.path is not None:              # relocatable: belongs to one user's profile
            continue
        schema = source.lookup(setting.schema, True) if source else None
        path = schema.get_path() if schema is not None else None
        if not path or not schema.has_key(setting.key):
            continue
        value = setting.value if setting.value is not None else GLib.Variant("as", list(setting.items))
        # Type annotations are needed where the type cannot be read off the text ("@as []").
        sections.setdefault(path.strip("/"), {})[setting.key] = value.print_(True)
    shell = sections.setdefault("org/gnome/shell", {})
    listed = GLib.Variant.parse(None, shell.get("enabled-extensions", "@as []"), None, None).unpack()
    uuid = cfg["branding"]["extension_uuid"]
    shell["enabled-extensions"] = GLib.Variant("as", list(dict.fromkeys([*listed, uuid]))).print_(True)
    shell["disable-user-extensions"] = "false"
    lines = ["# Desktop defaults of Privacy OS. A user's own settings take precedence.",
             "# Compiled by `dconf update`; removed by: sudo ./install.sh --rollback", ""]
    for path in sorted(sections):
        lines.append(f"[{path}]")
        lines += [f"{key}={value}" for key, value in sorted(sections[path].items())]
        lines.append("")
    return "\n".join(lines)


class _Recorder:
    """Writes below a destination root and notes what it created or changed.

    The note is written to disk *before* the change it describes, so a run
    that stops anywhere leaves a record that removal can work from. Only
    what is noted here is ever given a mode or removed again: a directory
    that was there before is not touched, whatever its permissions are.
    """

    def __init__(self, dest: Path) -> None:
        self.dest = dest
        try:
            self.manifest = json.loads((dest / MANIFEST).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.manifest = {}
        for key, empty in (("files", []), ("modified", {}), ("dirs", [])):
            self.manifest.setdefault(key, empty)

    def _make_parents(self, path: Path) -> None:
        """Create the directories above `path` that do not exist, and note each one."""
        missing = []
        directory = path.parent
        while directory != self.dest and not directory.exists():
            missing.append(directory)
            directory = directory.parent
        for directory in reversed(missing):
            absolute = "/" + str(directory.relative_to(self.dest))
            if absolute not in self.manifest["dirs"]:
                self.manifest["dirs"].append(absolute)
            directory.mkdir()
            os.chmod(directory, 0o755)

    def _note(self, absolute: str) -> None:
        if absolute not in self.manifest["files"] and absolute not in self.manifest["modified"]:
            self.manifest["files"].append(absolute)
        self.save()

    def target(self, absolute: str) -> Path:
        path = self.dest / absolute.lstrip("/")
        self._make_parents(path)
        return path

    def copy(self, source: Path, absolute: str, mode: int = 0o644) -> None:
        target = self.target(absolute)
        self._note(absolute)
        shutil.copyfile(source, target)
        os.chmod(target, mode)

    def write(self, absolute: str, text: str) -> None:
        target = self.target(absolute)
        self._note(absolute)
        target.write_text(text, encoding="utf-8")
        os.chmod(target, 0o644)

    def link(self, absolute: str, points_to: str) -> None:
        target = self.target(absolute)
        self._note(absolute)
        if target.is_symlink() or target.exists():
            target.unlink()
        target.symlink_to(points_to)

    def tree(self, source: Path, absolute: str) -> None:
        for path in sorted(source.rglob("*")):
            if path.is_dir() or "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            executable = os.access(path, os.X_OK)
            self.copy(path, f"{absolute}/{path.relative_to(source)}", 0o755 if executable else 0o644)

    def change(self, absolute: str, new_text) -> None:
        """Rewrite a file that may be someone else's; the original is kept for removal."""
        target = self.target(absolute)
        if absolute in self.manifest["files"]:           # ours from an earlier run
            # (also if that run noted it and stopped before writing it)
            current = target.read_text(encoding="utf-8") if target.exists() else None
            target.write_text(new_text(current), encoding="utf-8")
            os.chmod(target, 0o644)
            return
        if absolute not in self.manifest["modified"]:
            if not target.exists():
                self.write(absolute, new_text(None))
                return
            self.manifest["modified"][absolute] = base64.b64encode(target.read_bytes()).decode("ascii")
            self.save()                         # the original is on record before it is rewritten
        target.write_text(new_text(target.read_text(encoding="utf-8")), encoding="utf-8")

    def save(self) -> None:
        target = self.dest / MANIFEST
        self._make_parents(target)
        temporary = target.with_name(target.name + ".new")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(self.manifest, indent=1) + "\n")
        os.replace(temporary, target)


def stage(dest: str | Path, build: str | Path, source: str | Path | None = None,
          first_run: bool | None = None) -> list[str]:
    """Install the system-wide desktop below `dest`. Returns what was done, for the log.

    first_run: also start the first-run assistant at each user's first login
    (None = as the profile's first_run.enabled says).
    """
    dest, build = Path(dest), Path(build)
    source = Path(source) if source else paths.ROOT
    cfg, theme = config.load_config(), config.load_theme()
    uuid, app_id = cfg["branding"]["extension_uuid"], cfg["branding"]["app_id"]
    if not (build / "extension" / uuid / "metadata.json").is_file():
        raise FileNotFoundError(f"{build} holds no built extension; run tools/build.py first")
    previous_umask = os.umask(0o022)
    try:
        dest.mkdir(parents=True, exist_ok=True)      # a staging root that does not exist yet
        record = _Recorder(dest)
        for tree in _TREES:
            record.tree(source / tree, f"/{LIBDIR}/{tree}")
        for part in _BUILD_PARTS:
            record.tree(build / part, f"/{LIBDIR}/build/{part}")
        for command in _COMMANDS:
            record.link(f"/usr/bin/{command}", f"/{LIBDIR}/tools/{command}")
        record.tree(build / "extension" / uuid, f"/usr/share/gnome-shell/extensions/{uuid}")
        entry = (source / "frontend/data/control.desktop.in").read_text(encoding="utf-8")
        record.write(f"/usr/share/applications/{app_id}.desktop",
                     entry.replace("@EXEC@", "privacy-os-control").replace("@APP_ID@", app_id))
        record.copy(build / "icons" / f"{app_id}.svg", f"/usr/share/icons/hicolor/scalable/apps/{app_id}.svg")
        from .browser import APP_IDS
        for mode, browser_id in APP_IDS.items():
            entry = (source / f"frontend/data/browser-{mode}.desktop.in").read_text(encoding="utf-8")
            record.write(f"/usr/share/applications/{browser_id}.desktop",
                         entry.replace("@EXEC@", f"privacy-os-{mode}")
                         .replace("@APP_ID@", browser_id))
        if first_run is None:
            first_run = bool(cfg.get("first_run", {}).get("enabled"))
        if first_run:
            assistant = (source / "frontend/data/first-run.desktop.in").read_text(encoding="utf-8")
            record.write("/etc/xdg/autostart/org.privacyos.FirstRun.desktop",
                         assistant.replace("@APP_ID@", app_id))
        record.tree(build / "wallpapers", "/usr/share/backgrounds/privacy-os")
        record.write(f"/etc/dconf/db/{DATABASE}.d/00-privacy-os", keyfile(theme, cfg))
        record.change("/etc/dconf/profile/user", profile_text)
        for toolkit in ("gtk-4.0", "gtk-3.0"):
            stylesheet = build / "theme" / toolkit / "privacy-os.css"
            if stylesheet.is_file():
                record.copy(stylesheet, f"/etc/skel/.config/{toolkit}/privacy-os.css")
                record.change(f"/etc/skel/.config/{toolkit}/gtk.css",
                              lambda text: text if text and IMPORT_LINE in text
                              else IMPORT_LINE + "\n" + (text or ""))
        record.save()
    finally:
        os.umask(previous_umask)
    return [f"{len(record.manifest['files'])} files installed system-wide",
            f"desktop defaults: /etc/dconf/db/{DATABASE}.d (compiled by `dconf update`)",
            "new accounts get the stylesheet import from /etc/skel"]


def remove(dest: str | Path) -> list[str]:
    """Undo stage(): restore what was changed, delete what was created."""
    dest = Path(dest)
    try:
        manifest = json.loads((dest / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    for absolute, original in manifest.get("modified", {}).items():
        (dest / absolute.lstrip("/")).write_bytes(base64.b64decode(original))
    for absolute in manifest.get("files", []):
        path = dest / absolute.lstrip("/")
        if path.is_symlink() or path.exists():
            path.unlink()
    (dest / "etc/dconf/db" / DATABASE).unlink(missing_ok=True)       # compiled by `dconf update`
    (dest / MANIFEST).unlink(missing_ok=True)
    (dest / (MANIFEST + ".new")).unlink(missing_ok=True)
    # Only directories this installation created, deepest first, and only if empty now.
    # One that was there before stays, empty or not.
    for absolute in sorted(manifest.get("dirs", []), key=lambda name: name.count("/"), reverse=True):
        try:
            (dest / absolute.lstrip("/")).rmdir()
        except OSError:
            pass
    return [f"{len(manifest.get('files', []))} files removed, "
            f"{len(manifest.get('modified', {}))} restored"]


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="privacyos.system_desktop", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("stage", "remove", "keyfile"))
    parser.add_argument("--dest", default="/")
    parser.add_argument("--build", default=str(paths.ROOT / "build"))
    args = parser.parse_args(argv)
    if args.command == "keyfile":
        print(keyfile(config.load_theme(), config.load_config()), end="")
        return 0
    if args.dest == "/" and os.geteuid() != 0:
        print("changing the system needs root", file=sys.stderr)
        return 5
    try:
        lines = stage(args.dest, args.build) if args.command == "stage" else remove(args.dest)
    except (OSError, config.ConfigError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for line in lines or ["nothing was installed"]:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
