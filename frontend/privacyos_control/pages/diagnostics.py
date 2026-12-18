"""Diagnostics: local checks, hardware and versions. Nothing leaves the machine."""

from __future__ import annotations

import json
import time
from dataclasses import asdict

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, Gtk  # noqa: E402

from privacyos import check  # noqa: E402
from privacyos.probe import firewall, hardware, system  # noqa: E402

from .. import widgets  # noqa: E402
from ..widgets import Column, KeyValues, Page, Panel, Table  # noqa: E402

_SEVERITY = {check.PASS: "secure", check.FAIL: "error", check.WARNING: "warning",
             check.NOT_TESTED: "neutral", check.NOT_SUPPORTED: "neutral"}


class DiagnosticsPage(Page):
    key, title, icon = "diagnostics", "Diagnostics", "pos-diagnostics-symbolic"

    def __init__(self, ctx) -> None:
        super().__init__(ctx)
        self._results: list = []
        self._busy = False
        rerun = widgets.button("Run checks")
        rerun.connect("clicked", lambda *_: self._run())
        export = widgets.button("Export diagnostic report…")
        export.connect("clicked", lambda *_: self._export())
        self._summary = widgets.label("", "pos-muted", hexpand=True)
        self.append(self.toolbar(rerun, export, self._summary))

        self._table = Table([
            Column("Area", lambda r: r.section, mono=True, width=84),
            Column("Check", lambda r: r.name, width=230),
            Column("Result", lambda r: r.status, mono=True, width=130,
                   severity=lambda r: _SEVERITY[r.status],
                   dot=lambda r: _SEVERITY[r.status] if r.status in (
                       check.PASS, check.FAIL, check.WARNING) else None),
            Column("Detail", lambda r: r.detail, expand=True),
        ], key=lambda r: (r.section, r.name), empty_text="Running checks…", min_height=240)
        self.append(self._table)

        # One fact per line: a value can be long (every other firewall manager found on
        # the machine, a CPU's full name) and needs the width of its panel.
        self._system = KeyValues()
        self._hardware = KeyValues()
        self.append(widgets.side_by_side(Panel("Software", self._system),
                                         Panel("Hardware", self._hardware)))
        note = widgets.label(
            "Checks read local state only. A result is PASS only when it was actually "
            "measured; reports are written to a file you choose and are never transmitted.",
            "pos-small", wrap=True)
        note.add_css_class("pos-faint")
        self.append(note)

    def refresh(self) -> None:
        if not self._results:
            self._run()

    def _run(self) -> None:
        if self._busy:
            return
        self._busy = True
        self._summary.set_text("Running checks…")

        def work():
            results, meta = check.run_checks()
            view = firewall.view()
            return results, meta, system.versions(), hardware.cpu(), hardware.gpus(), \
                hardware.secure_boot(), hardware.connected_displays(), view

        self.ctx.run_async(work, self._done)

    def _done(self, result) -> None:
        self._busy = False
        if isinstance(result, Exception):
            self._summary.set_text(f"Checks failed to run: {result}")
            self._table.set_empty_text(str(result))
            return
        self._results, self._meta, versions, cpu, gpus, secure_boot, displays, view = result
        self._table.update(self._results)
        counts = {s: sum(1 for r in self._results if r.status == s) for s in _SEVERITY}
        self._summary.set_text(" · ".join(f"{count} {status}" for status, count in counts.items())
                               + time.strftime(" · %H:%M:%S"))

        sysinfo = self._system
        sysinfo.set("Ubuntu", str(versions.get("ubuntu_pretty")))
        sysinfo.set("Kernel", str(versions.get("kernel")))
        sysinfo.set("GNOME Shell", f"{versions.get('gnome_shell')} ({system.session()['type']})")
        sysinfo.set("GTK / libadwaita", f"{versions.get('gtk4')} / {versions.get('libadwaita')}")
        sysinfo.set("systemd", str(versions.get("systemd")))
        sysinfo.set("NetworkManager", str(versions.get("networkmanager")))
        sysinfo.set("nftables", str(versions.get("nftables")))
        sysinfo.set("Python", str(versions.get("python")))
        sysinfo.set("Backend service", "running" if self.ctx.status is not None
                    else "not running", None if self.ctx.status is not None else "warning")
        sysinfo.set("Other firewall managers",
                    "; ".join(f"{n}: {s}" for n, s in view.managers) or "none")

        hw = self._hardware
        hw.set("CPU", f"{cpu.model} ({cpu.architecture})")
        for index, gpu in enumerate(gpus, 1):
            hw.set(f"Graphics {index}", f"{gpu.vendor} {gpu.name}")
            hw.set(f"Graphics {index} driver", gpu.driver or "no driver bound",
                   None if gpu.driver else "warning")
        nvidia = hardware.nvidia_state(gpus)
        hw.set("NVIDIA driver", hardware.NVIDIA_STATE_TEXT[nvidia], "warning" if nvidia == "missing" else None)
        hw.set("Secure Boot", secure_boot)
        hw.set("Displays", ", ".join(f"{name} {mode}" for name, mode in displays) or "none")

    def _export(self) -> None:
        payload = {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "meta": getattr(self, "_meta", {}),
            "results": [asdict(r) for r in self._results],
            "versions": system.versions(),
            "hardware": {"cpu": asdict(hardware.cpu()),
                         "gpus": [asdict(g) for g in hardware.gpus()],
                         "secure_boot": hardware.secure_boot()},
        }
        text = json.dumps(payload, indent=2) + "\n"
        dialog = Gtk.FileDialog(title="Export diagnostic report",
                                initial_name=time.strftime("privacy-os-diagnostics-%Y%m%d-%H%M%S.json"))

        def saved(source, result) -> None:
            try:
                target = source.save_finish(result)
                target.replace_contents(text.encode("utf-8"), None, False,
                                        Gio.FileCreateFlags.PRIVATE, None)
                self._summary.set_text(f"Report written to {target.get_path()}")
            except GLib.Error as error:
                if not error.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                    self._summary.set_text(f"Export failed: {error.message}")

        dialog.save(self.get_root(), None, saved)
