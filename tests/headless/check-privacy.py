#!/usr/bin/env python3
"""Drive the Privacy Services page against the test double of the service.

Runs inside the headless test shell (tests/headless/run.sh). Builds the real page with
the real context, selects real rows, moves the real switch, and checks what the page
shows and what was changed.

The components are made up (this machine's services must not decide the check). What
the switch changes is a scratch directory tree, through the real hardening code; in
place of pkexec the helper's own code is called here, as root would run it.

    check-privacy.py CALL_LOG enforced|unenforced|old
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for entry in ("lib", "frontend"):
    sys.path.insert(0, str(ROOT / entry))

import gi  # noqa: E402
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from privacyos import harden, restrict  # noqa: E402
from privacyos.probe import services  # noqa: E402
from privacyos.probe.services import ActivationPath, ComponentStatus  # noqa: E402
from privacyos_control.context import Context  # noqa: E402
from privacyos_control.pages.privacy import PrivacyPage  # noqa: E402

LOG, SCENARIO = Path(sys.argv[1]), sys.argv[2]
failures = 0

# ── a scratch system the switch may change ──────────────────────────────────
TMP = Path(tempfile.mkdtemp(prefix="pos-privacy-"))
TREE, STATE, HOME = TMP / "root", TMP / "state", TMP / "home"
UNIT = "[Unit]\nDescription=test\n[Service]\nExecStart=/bin/true\n"
for relative, text in {
        "usr/lib/systemd/system/motd-news.timer": "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
        "usr/lib/systemd/system/motd-news.service": UNIT,
        "usr/lib/systemd/system/avahi-daemon.service": UNIT,
        "usr/lib/systemd/system/tailscaled.service": UNIT,
        "etc/default/motd-news": "ENABLED=1\n"}.items():
    (TREE / relative).parent.mkdir(parents=True, exist_ok=True)
    (TREE / relative).write_text(text)
HOME.mkdir()
subprocess.run(["systemctl", f"--root={TREE}", "enable", "motd-news.timer"], check=True, capture_output=True)


def spec(key, name, level="strict", **more):
    return dict({"id": key, "name": name, "category": "network", "level": level,
                 "purpose": f"What {name} is for.", "network": f"What {name} sends.",
                 "affects": f"What is lost without {name}.", "manual": None}, **more)


CATALOG = {"components": [
    spec("avahi", "Avahi (test)", units=["avahi-daemon.service"]),
    spec("tailscale", "Tailscale (test)", level="manual", units=["tailscaled.service"]),
    spec("bluetooth", "Bluetooth (test)", level="manual", firewall="none"),
    spec("wpad", "Proxy discovery (test)", level="standard"),
    spec("notifier", "Notifier (test)", level="strict"),          # a program started at login
    spec("motd-news", "MOTD news (test)", level="standard", units=["motd-news.timer", "motd-news.service"],
         checks=[{"type": "keyfile", "path": "/etc/default/motd-news", "key": "ENABLED", "want": "0"}]),
]}
SPECS = {c["id"]: c for c in CATALOG["components"]}


def system_tool():
    return harden.Hardener(CATALOG, root=str(TREE), state_dir=STATE)


def user_tool():
    return harden.Hardener(CATALOG, root=str(TREE), state_dir=TMP / "userstate", user=True, home=HOME,
                           running_system=False)


helper_calls: list[list[str]] = []
helper_answer: list[int] = []            # exit statuses pkexec itself would give, used once each


def run_helper(argv):
    helper_calls.append(list(argv[2:]))
    if helper_answer:
        return subprocess.CompletedProcess(argv, helper_answer.pop(0), "", "")
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = harden.helper_main(argv[2:], catalog=CATALOG, euid=lambda: 0, hardener=lambda catalog: system_tool())
    return subprocess.CompletedProcess(argv, code, out.getvalue(), err.getvalue())


def restrictor(**changes):
    for name in ("helper", "action"):
        (TMP / name).write_text("")
    settings = dict(helper=str(TMP / "helper"), action_file=str(TMP / "action"), pkexec="/usr/bin/pkexec",
                    run=run_helper, system=system_tool, user=user_tool)
    settings.update(changes)
    return restrict.Restrictor(CATALOG, **settings)


def masked(unit: str) -> bool:
    return system_tool()._masked(unit, "system")


def made_up_audit(_catalog=None, facts=None) -> list:
    """What an audit would find — a new list every time, as the real one gives."""
    def unit(name, live, cgroup):
        closed = masked(name)
        return ActivationPath(name.rsplit(".", 1)[-1], name, "system", "masked" if closed else "active",
                              False if closed else True, live and not closed, cgroup)
    avahi = ComponentStatus(SPECS["avahi"], state=services.RUNNING, paths=[
        unit("avahi-daemon.service", True, "system.slice/avahi-daemon.service")])
    tail = ComponentStatus(SPECS["tailscale"], state=services.RUNNING, paths=[
        unit("tailscaled.service", True, "system.slice/tailscaled.service")])
    bluetooth = ComponentStatus(SPECS["bluetooth"], state=services.RUNNING, paths=[
        ActivationPath("service", "bluetooth.service", "system", "active", True, True,
                       "system.slice/bluetooth.service")])
    wpad = ComponentStatus(SPECS["wpad"], state=services.ENABLED)
    notifier = ComponentStatus(SPECS["notifier"], state=services.ENABLED, app_ids=["test-notifier"], paths=[
        ActivationPath("autostart", "test-notifier.desktop", "system", "starts at login", True)])
    off = masked("motd-news.timer")
    motd = ComponentStatus(SPECS["motd-news"], state=services.DISABLED if off else services.ENABLED,
                           verified=off, paths=[
        unit("motd-news.timer", False, "system.slice/motd-news.service"),
        unit("motd-news.service", False, "system.slice/motd-news.service")])
    return [avahi, tail, bluetooth, wpad, notifier, motd]


services.audit = made_up_audit


def spin(condition, seconds=8.0) -> bool:
    context, deadline = GLib.MainContext.default(), time.monotonic() + seconds
    while time.monotonic() < deadline:
        while context.iteration(False):
            pass
        if condition():
            return True
        time.sleep(0.05)
    return False


def check(name: str, ok: bool) -> None:
    global failures
    failures += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}")


def calls(method: str) -> list[str]:
    return [entry for entry in LOG.read_text().splitlines() if entry.startswith(method)]


def select(page, key) -> None:
    store = page._table.store
    for position in range(store.get_n_items()):
        if store.get_item(position).key == key:
            page._table.selection.set_selected(position)
            return
    page._table.selection.set_selected(Gtk.INVALID_LIST_POSITION)


def row(page, key):
    return next(c for c in page._audit if c.id == key)


def shown(page, key) -> tuple[str, str]:
    """(restriction, firewall) as the table shows them for one component."""
    component = row(page, key)
    return services.STATE_TEXT[page._shown(component)], page._verdict(component).text


def flip(page) -> None:
    """What a click on the switch does."""
    page._restrict.set_active(not page._restrict.get_active())


def settled() -> bool:
    """Nothing is being changed, and what is restricted has been read since."""
    return not page._busy and not page._reading


Adw.init()
ctx = Context()
ctx.start()
window = Gtk.Window(default_width=1280, default_height=900)
page = PrivacyPage(ctx)
page._restrictor = restrictor()
window.set_child(page)
window.present()
ctx.subscribe(page.refresh)

check("the service is reachable", spin(lambda: ctx.status is not None))
page.reload()
check("the components are listed", spin(lambda: len(page._audit) == 6 and page._table.store.get_n_items() == 6))
check("what is restricted has been read", spin(lambda: set(page._states) == set(SPECS)))

if SCENARIO == "enforced":
    check("the service was asked about every cgroup that is judged, and about nothing below the firewall",
          spin(lambda: bool(calls("Reach"))) and "bluetooth" not in calls("Reach")[0]
          and "avahi-daemon.service" in calls("Reach")[0])
    check("the first line says what the mode means for everything listed",
          spin(lambda: "Controlled Internet is enforced" in page._firewall.get_text())
          and "gets no name looked up" in page._firewall.get_text()
          and page._firewall.has_css_class("pos-secure"))
    check("a program started at login is judged as the application it runs as",
          "app:test-notifier" in calls("Reach")[0]
          and spin(lambda: shown(page, "notifier") == ("Blocked by firewall", "blocked")))
    # A permission given elsewhere (the Applications page, the command line) while this page
    # is open: an answer from before it must not stand.
    given = []
    ctx.backend.call("SetAppPermission", GLib.Variant("(ssa{sv})", ("test-notifier", "internet", {})),
                     lambda ok, result: given.append(ok))
    check("when it is given a permission the row follows at once: no longer blocked",
          spin(lambda: bool(given)) and spin(lambda: shown(page, "notifier") == ("Enabled", "permitted"), 3))
    ctx.backend.call("SetAppPermission", GLib.Variant("(ssa{sv})", ("test-notifier", "blocked", {})),
                     lambda ok, result: given.append(ok))
    check("and when it is taken away again, blocked again",
          spin(lambda: len(given) == 2) and spin(lambda: shown(page, "notifier") == ("Blocked by firewall", "blocked"), 3))
    check("a running service without a permission is shown as blocked by the firewall",
          spin(lambda: shown(page, "avahi") == ("Blocked by firewall", "blocked")))
    check("one that holds a permission is shown as running and permitted",
          shown(page, "tailscale") == ("Running", "permitted"))
    check("what happens below the firewall is never called blocked",
          shown(page, "bluetooth") == ("Running", "not its matter"))
    check("what is tied to no program is not called blocked either",
          shown(page, "wpad") == ("Enabled", "—"))
    check("the counts above the table follow what is shown",
          "blocked by firewall" in page._summary.get_text() and "1 running" not in page._summary.get_text().replace("2 running", ""))
    select(page, "avahi")
    check("the detail says why, in a sentence",
          spin(lambda: page._detail.get_visible())
          and "none of its own services and programs holds a permission" in " ".join(
              child.get_text() for child in page._facts if isinstance(child, Gtk.Label)))

    # ── the switch ───────────────────────────────────────────────────────────
    select(page, "motd-news")
    check("a component that can be restricted has a switch that works, off",
          spin(lambda: page._restrict.get_sensitive()) and not page._restrict.get_active()
          and "administrator's password" in page._note.get_text())
    # On a real system reading what is restricted takes a moment (it took 1.5 s on the
    # machine of the independent read); here it is instant, so it is slowed for this one.
    read_states = page._restrictor.states
    page._restrictor.states = lambda: (time.sleep(0.8), read_states())[1]
    flip(page)
    check("the click is not taken for the result: the switch waits",
          not page._restrict.get_state() and "Restricting" in page._result.get_text())
    check("the helper was asked for exactly that component, once",
          spin(lambda: helper_calls == [["apply", "motd-news"]]))
    check("its units are masked and its setting changed",
          spin(lambda: masked("motd-news.timer") and masked("motd-news.service"))
          and "ENABLED=0" in (TREE / "etc/default/motd-news").read_text())
    # Found by an independent read: between the end of a change and the new reading of what
    # is restricted, the switch showed the old state and could be clicked.
    locked = []
    spin(lambda: (not page._busy) and (locked.append((page._reading, page._restrict.get_sensitive())) or True))
    check("until what is restricted has been read again, the switch is locked",
          locked[-1] == (True, False) and "Reading" in page._note.get_text())
    page._restrictor.states = read_states
    check("the switch is on, because it is on record",
          spin(lambda: settled() and page._restrict.get_active() and page._restrict.get_state())
          and page._states["motd-news"].system and page._restrict.get_sensitive())
    check("the page says how it ended, and the table follows",
          "MOTD news (test): restricted." in page._result.get_text() and shown(page, "motd-news")[0] == "Disabled"
          and page._restricted_text(row(page, "motd-news")) == "yes")
    flip(page)
    check("switching it off puts everything back as it was",
          spin(lambda: helper_calls[-1] == ["revert", "motd-news"] and not masked("motd-news.timer") and settled())
          and "ENABLED=1" in (TREE / "etc/default/motd-news").read_text()
          and "put back as it was" in page._result.get_text()
          and spin(lambda: not page._restrict.get_active()))

    helper_answer.append(126)
    before = len(helper_calls)
    flip(page)
    check("a dismissed password dialog changes nothing, and the page says so",
          spin(lambda: len(helper_calls) == before + 1 and settled())
          and not masked("motd-news.timer") and "Not authorised" in page._result.get_text()
          and page._result.has_css_class("pos-warning")
          and spin(lambda: not page._restrict.get_active() and not page._restrict.get_state()))

    # The helper ends without an error and has done nothing (its own plan had nothing left):
    # "restricted" must not be said of that.
    helper_answer.append(0)
    before = len(helper_calls)
    flip(page)
    check("a helper that did nothing is not reported as having restricted",
          spin(lambda: len(helper_calls) == before + 1 and settled())
          and "nothing was changed" in page._result.get_text() and not page._restrict.get_active())

    select(page, "wpad")
    check("where nothing can be switched off from here, the switch is not offered and says so",
          spin(lambda: not page._restrict.get_sensitive()) and "Nothing of it" in page._note.get_text())

    # ── a set ────────────────────────────────────────────────────────────────
    before = len(helper_calls)
    page.ask_set("standard", "Standard set", "telemetry")
    check("a set is asked about first, and names what it covers",
          page.pending_set is not None and page.pending_set[1] == ["wpad", "motd-news"]
          and len(helper_calls) == before)
    page.answer_set(False, True)
    check("Cancel does nothing", spin(lambda: page.pending_set is None, 1) and len(helper_calls) == before)
    page.ask_set("standard", "Standard set", "telemetry")
    page.answer_set(True, True)
    check("after confirming, the helper gets the set in one request",
          spin(lambda: len(helper_calls) == before + 1 and settled())
          and helper_calls[-1] == ["apply", "motd-news"] and masked("motd-news.timer"))
    check("of a set, it says how much of it was there to restrict",
          "1 of 2 restricted" in page._result.get_text())
    page.ask_restore_all()
    check("putting everything back is asked about too",
          page.pending_set is not None and page.pending_set[1] == ["motd-news"])
    page.answer_set(True, False)
    check("and takes it all back",
          spin(lambda: helper_calls[-1] == ["revert", "motd-news"] and not masked("motd-news.timer") and settled()))

    # ── a record an older version left for root only ─────────────────────────
    # Found by the second independent read: the reason was shown only on rows with
    # something left to do; the others said "Already off, and not by this switch", and
    # "Put everything back" answered that nothing was restricted.
    os.chmod(STATE, 0o000)
    if os.access(STATE / "manifest.json", os.R_OK):
        check("(skipped: this user reads everything)", True)
    else:
        select(page, "wpad")
        page._rescan()
        check("with a record that cannot be read, no row says what it does not know",
              spin(lambda: settled() and "cannot be read" in page._note.get_text())
              and not page._restrict.get_sensitive() and page._restricted_text(row(page, "wpad")) == "?"
              and "sudo ./update.sh" in page._note.get_text())
        before = len(helper_calls)
        page.ask_restore_all()
        check("putting everything back says so too, and asks nothing",
              "cannot be read" in page._result.get_text() and page.pending_set is None
              and len(helper_calls) == before)
        page.ask_set("standard", "Standard set", "telemetry")
        check("and so does a set", page.pending_set is None and len(helper_calls) == before)
    os.chmod(STATE, 0o755)
    page._rescan()
    check("once it can be read, the page is as before",
          spin(lambda: settled() and not page._record_problem) and page._restricted_text(row(page, "wpad")) == "no")

    # ── no helper ────────────────────────────────────────────────────────────
    page._restrictor = restrictor(helper=str(TMP / "not-installed"))
    select(page, "avahi")
    page.reload()
    check("without the helper the switch is disabled and says what to run",
          spin(lambda: not page._restrict.get_sensitive() and "sudo ./" in page._note.get_text()))
    check("the page itself asked the service for nothing but what the rules give (the two permissions were this check's)",
          {entry.split()[0] for entry in LOG.read_text().splitlines()} <= {"GetStatus", "Reach", "SetAppPermission"}
          and len(calls("SetAppPermission")) == 2)

elif SCENARIO == "unenforced":
    check("with no mode the first line warns that nothing is blocked",
          spin(lambda: "nothing is blocked" in page._firewall.get_text())
          and page._firewall.has_css_class("pos-warning"))
    check("nothing is shown as blocked by the firewall",
          spin(lambda: shown(page, "avahi") == ("Running", "not enforced"))
          and "blocked by firewall" not in page._summary.get_text())
    select(page, "motd-news")
    check("the switch works all the same: it does not depend on the firewall",
          spin(lambda: page._restrict.get_sensitive()))

elif SCENARIO == "old":
    check("a service that cannot be asked is not taken for one that said blocked",
          spin(lambda: shown(page, "avahi") == ("Running", "not reported")))
    check("and it was not asked", not calls("Reach"))
    check("an older service's word is not stretched to name lookups: it enforces, and that is all that is said",
          "Controlled Internet is enforced" in page._firewall.get_text()
          and "name looked up" not in page._firewall.get_text())
    backend = ctx.backend
    ctx.unsubscribe(page.refresh)
    backend.status = None
    page.refresh()
    check("without the service the first line claims nothing",
          "not known" in page._firewall.get_text() and not page._firewall.has_css_class("pos-secure"))
    check("and no row is shown as blocked", shown(page, "avahi") == ("Running", "unknown"))

shutil.rmtree(TMP, ignore_errors=True)
print("all checks passed" if not failures else f"{failures} check(s) FAILED")
sys.exit(1 if failures else 0)
