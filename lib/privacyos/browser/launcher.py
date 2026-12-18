"""Launch the broker in an application scope, and the UI in an empty network namespace."""
from __future__ import annotations

import fcntl
import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import uuid

from . import APP_IDS, TITLES
from .network import Broker
from .librewolf import package_directory, prepare_bundle

ROOT = Path(__file__).resolve().parents[3]
PYTHON = "/usr/bin/python3"
BWRAP = Path("/usr/lib/privacy-os/privacy-os-browser-bwrap")
BOOTSTRAP = "import sys;sys.path.insert(0,sys.argv.pop(1));from privacyos.browser.launcher import main;sys.exit(main())"


def sandbox_command(mode: str, profile: Path, downloads: Path, broker: Path,
                    wayland: Path, command: list[str] | None = None,
                    *, bundle: Path, package: Path) -> list[str]:
    args = [str(BWRAP), "--die-with-parent", "--new-session", "--unshare-all",
            "--cap-drop", "ALL", "--clearenv", "--ro-bind", "/usr", "/usr"]
    for name in ("bin", "sbin", "lib", "lib64"):
        source = Path("/" + name)
        if source.is_symlink():
            args += ["--symlink", os.readlink(source), str(source)]
        elif source.exists():
            args += ["--ro-bind", str(source), str(source)]
    for name in ("/etc/ld.so.cache", "/etc/fonts", "/etc/ssl/certs", "/etc/ca-certificates",
                 "/etc/localtime"):
        if Path(name).exists():
            args += ["--ro-bind", name, name]
    args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
             "--tmpfs", "/sys", "--dir", "/sys/block", "--dir", "/sys/bus",
             "--dir", "/sys/class", "--dir", "/sys/dev", "--dir", "/sys/devices",
             "--remount-ro", "/sys",
             "--dir", "/run/user", "--dir", "/run/browser", "--chmod", "0700", "/run/browser",
             "--ro-bind", str(ROOT / "lib/privacyos"), "/app/privacyos",
             "--bind", str(profile), "/home/browser",
             "--bind", str(downloads), "/home/browser/Downloads",
             "--ro-bind", str(broker), "/run/browser/network.sock",
             "--ro-bind", str(wayland), "/run/browser/wayland-0",
             "--chdir", "/home/browser"]
    args += ["--ro-bind", str(bundle / "policies.json"), str(package / "distribution/policies.json"),
             "--ro-bind", str(bundle / "start.html"), "/run/browser/start.html",
             "--ro-bind", str(bundle / "userChrome.css"), "/home/browser/profile/chrome/userChrome.css"]
    env = {"PATH": "/usr/bin:/bin", "HOME": "/home/browser", "USER": "browser",
           "XDG_RUNTIME_DIR": "/run/browser", "XDG_CONFIG_HOME": "/home/browser/.config",
           "XDG_DATA_HOME": "/home/browser/.local/share", "XDG_CACHE_HOME": "/home/browser/.cache",
           "WAYLAND_DISPLAY": "wayland-0", "GDK_BACKEND": "wayland",
           "GSETTINGS_BACKEND": "memory", "GTK_USE_PORTAL": "0", "NO_AT_BRIDGE": "1",
           "LANG": "C.UTF-8",
           "MOZ_ENABLE_WAYLAND": "1", "MOZ_DBUS_REMOTE": "0"}
    for key, value in env.items():
        args += ["--setenv", key, value]
    args += command or [PYTHON, "-IB", "-c",
                        "import sys;sys.path.insert(0,'/app');from privacyos.browser.librewolf import run;sys.exit(run(sys.argv[1]))", mode]
    return args


def private_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        raise RuntimeError(f"Browser directory must be owned by you and not be a link: {path}")
    path.chmod(0o700)
    return path.resolve()


def check_helper() -> None:
    try:
        meta = BWRAP.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o6022:
            raise OSError("unsafe helper ownership or permissions")
        digest = lambda path: hashlib.sha256(path.read_bytes()).digest()
        if digest(BWRAP) != digest(Path("/usr/bin/bwrap")):
            raise OSError("bubblewrap has been updated")
    except OSError as exc:
        raise RuntimeError("The browser system helper is missing or needs an update. "
                           "Run sudo ./update.sh from your Privacy OS checkout. "
                           "If needed, install bubblewrap and the native LibreWolf package first.") from exc


def launch(mode: str) -> int:
    check_helper()
    if os.getuid() == 0:
        raise RuntimeError("Start the browser as your desktop user, not root.")
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    display = os.environ.get("WAYLAND_DISPLAY", "")
    if not display:
        raise RuntimeError("These browsers need a Wayland desktop session.")
    wayland = Path(display) if display.startswith("/") else runtime / display
    if not stat.S_ISSOCK(wayland.stat().st_mode):
        raise RuntimeError("The Wayland display is not available.")
    package = package_directory()
    base = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share")))
    profile = private_directory(base / "privacy-os-browsers" / "librewolf" / mode)
    downloads = private_directory(Path.home() / "Downloads" / ("LibreWolf Web" if mode == "web" else "LibreWolf VPN and Local"))
    lock = os.open(profile.parent / f".{mode}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"{TITLES[mode]} is already open. Use its + button to open another tab.") from None
        with tempfile.TemporaryDirectory(prefix="privacy-browser-", dir=runtime) as work:
            prepare_bundle(Path(work), mode, package)
            proxy = Path(work) / "proxy.sock"
            with Broker(str(proxy), mode) as broker:
                proxy.chmod(0o600)
                thread = threading.Thread(target=broker.serve_forever, daemon=True)
                thread.start()
                try:
                    child = subprocess.Popen(sandbox_command(mode, profile, downloads, proxy, wayland,
                                                             bundle=Path(work), package=package))
                    old = {}
                    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                        old[sig] = signal.signal(sig, lambda *_: child.terminate())
                    try:
                        code = child.wait()
                    finally:
                        for sig, handler in old.items():
                            signal.signal(sig, handler)
                    if code:
                        raise RuntimeError("The browser sandbox could not start or stopped unexpectedly. "
                                           "No unsandboxed browser was opened. Check bubblewrap and LibreWolf installation.")
                    return 0
                finally:
                    broker.shutdown()
                    thread.join(timeout=2)
    finally:
        os.close(lock)


def show_error(message: str) -> None:
    print(f"Privacy OS browser: {message}", file=sys.stderr)
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk
        dialog = Gtk.MessageDialog(message_type=Gtk.MessageType.ERROR, buttons=Gtk.ButtonsType.CLOSE,
                                   text="The browser could not open", secondary_text=message)
        dialog.run()
        dialog.destroy()
    except Exception:
        pass


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in APP_IDS:
        print("Usage: privacy-os-web | privacy-os-private", file=sys.stderr)
        return 2
    mode = sys.argv[1]
    try:
        # A scope for the broker and all its children: existing per-application
        # permissions apply also when launched from a terminal. No automatic grant.
        cgroup = Path("/proc/self/cgroup").read_text()
        pattern = rf"/app-{re.escape(APP_IDS[mode])}-[0-9a-f]{{32}}\.scope(?:/|$)"
        if not re.search(pattern, cgroup.strip()):
            command = ["/usr/bin/systemd-run", "--user", "--scope", "--collect", "--quiet",
                       "--slice=app.slice", f"--unit=app-{APP_IDS[mode]}-{uuid.uuid4().hex}.scope",
                       PYTHON, "-IB", "-c", BOOTSTRAP, str(ROOT / "lib"), mode]
            return subprocess.call(command)
        return launch(mode)
    except (OSError, RuntimeError, ValueError) as exc:
        show_error(str(exc))
        return 1
