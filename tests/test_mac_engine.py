"""MAC address randomisation as an operation of the policy service.

The specification asks for a graphical control that works: "Do not implement graphical
toggles that merely change configuration labels." So the service itself writes the policy
NetworkManager reads and tells it to read it again, and gives one interface a new address
on request. What it must not do: reconnect anything that was not asked for, bring up
what is down, touch an adapter NetworkManager does not manage (one in monitor mode) or
that something else configured, replace a file somebody edited by hand — or say that an
interface has a new address when it has not.

An independent read of the first version found that last one: "reconnects with a new
address" was a prediction. For an adapter NetworkManager's configuration exempts from
address changes the connection was cut and the address stayed. What can be known
beforehand is a refusal now, and what is said is what was asked of NetworkManager.

A second read, of the rework, found that what the rework had added — the service looking
40 seconds later and, if the interface was not back, putting the old address back and
connecting it once more — acted on a picture 40 seconds old: after the user had
disconnected, switched the interface off, or closed the lid. It is gone. The service
does what it is asked when it is asked, and nothing later by itself; the address in use
is what the kernel says, and the page shows that.
"""

import contextlib
import unittest

from tests import ROOT  # noqa: F401
from tests.test_engine import Case
from privacyos import macpolicy
from privacyos.policy.engine import Engine, EngineError

WIFI, WIRED, MONITOR, TUNNEL, DOCKER = "wlp2s0", "enp3s0", "wlx00c0ca000001", "wg0", "veth12ab"
T = [f"{number:016x}" for number in range(1, 9)]          # the tokens the engine will draw, in order


def device(kind="wifi", managed=True, connected=True, **more) -> dict:
    return dict({"kind": kind, "managed": managed, "connected": connected, "external": False,
                 "connection": "home" if connected else "", "own_address": "", "own_stable_id": False,
                 "user_only": "", "driver": "iwlwifi"}, **more)


class Addresses:
    """Stands in for privacyos_netpolicyd.macctl.MacControl: one file, one NetworkManager,
    and what the kernel says about each interface."""

    def __init__(self, log):
        self.log = log
        self.text: str | None = None           # what our file holds; None: there is none
        self.operations = 0
        self.running = True                    # NetworkManager
        self.scanning = False                  # what the other files say about scanning
        self.write_error = self.reactivate_error = ""
        self.exemptions: dict[str, bool | None] = {}
        self.devices = {WIFI: device(), WIRED: device("ethernet", connected=False, driver="e1000e"),
                        MONITOR: device(managed=False, connected=False, driver="rtl8812au"),
                        TUNNEL: device("other"),
                        DOCKER: device("ethernet", external=True, connection="veth12ab", driver="veth")}

    def policy(self):
        return None if self.text is None else macpolicy.parse(self.text)

    def write(self, settings, generations):
        if self.write_error:
            raise OSError(self.write_error)
        self.text = macpolicy.render(settings, [], generations)
        self.log.append("mac:write")

    def reload(self):
        self.log.append("nm:reload")
        return self.running

    def device(self, name):
        found = self.devices.get(name)
        return dict(found, _name=name) if found else None

    def reactivate(self, found):
        if self.reactivate_error:
            raise RuntimeError(self.reactivate_error)
        self.log.append(f"nm:reactivate:{found['_name']}")

    def exempt(self, name, kind, driver):
        return self.exemptions.get(name, False)

    def scan_default(self):
        return self.scanning

    @contextlib.contextmanager
    def operation(self):
        """All the requests made inside share one time limit."""
        self.operations += 1
        yield


class MacCase(Case):
    def setUp(self):
        super().setUp()
        self.links.up.update({MONITOR: True, TUNNEL: True, DOCKER: True})
        self.mac = Addresses(self.log)
        self.engine = Engine(firewall=self.firewall, links=self.links, radios=self.radios,
                             apps=self.apps, settings=self.settings, clock=self.clock,
                             watchdog=self.watchdog, mac=self.mac)
        tokens = iter(T)
        self.engine.mac_token = lambda: next(tokens)

    def written(self) -> dict:
        return macpolicy.parse(self.mac.text)

    def given(self, wifi="per-connection", ethernet="per-boot", scan=True, generations=None):
        self.mac.text = macpolicy.render({"wifi": wifi, "ethernet": ethernet, "scan": scan}, [], generations)

    def notice(self) -> str:
        return self.engine.status()["notice"]

    def later(self, seconds: float) -> None:
        """Time passes and the service makes its rounds."""
        self.clock.advance(seconds)
        self.engine.tick()


class WhereItIsOffered(Case):
    def test_a_service_without_that_part_does_not_offer_it(self):
        self.assertNotIn("mac", self.engine.status()["capabilities"])
        for call in (lambda: self.engine.set_mac_policy("random", "random", True),
                     lambda: self.engine.regenerate_mac("wlp2s0")):
            with self.assertRaisesRegex(EngineError, "not managed on this system"):
                call()

    def test_its_status_then_knows_nothing_about_the_policy(self):
        status = self.engine.status()
        self.assertEqual((status["mac_randomization"], status["mac_wifi"], status["mac_ethernet"],
                          status["mac_scan"]), ("unknown", "", "", False))


class ThePolicy(MacCase):
    def test_it_is_offered(self):
        self.assertIn("mac", self.engine.status()["capabilities"])

    def test_it_is_written_and_networkmanager_is_told_in_that_order(self):
        notes = self.engine.set_mac_policy("random", "per-boot", False)
        self.assertEqual(self.written(), {"wifi": "random", "ethernet": "per-boot", "scan": False,
                                          "generations": {}})
        self.assertEqual(self.log, ["mac:write", "nm:reload"])
        self.assertRegex(" ".join(notes), "next time .* connects")

    def test_nothing_is_reconnected_for_it(self):
        self.engine.set_mac_policy("random", "random", True)
        self.assertEqual([entry for entry in self.log if "reactivate" in entry or entry.startswith("link:")], [])

    def test_listeners_hear_of_it(self):
        heard = []
        self.engine.on_change(lambda: heard.append(self.engine.status()["mac_wifi"]))
        self.engine.set_mac_policy("random", "off", True)
        self.assertEqual(heard, ["random"])

    def test_what_is_not_a_policy_is_refused_before_anything_is_written(self):
        for wifi, ethernet, scan in (("permanent", "off", True), ("random", "stable", True),
                                     (None, "off", True), ("random", ["off"], True),
                                     ("random", "off", "yes"), ("random", "off", 1), ("random", "off", None),
                                     ("random\nwifi.cloned-mac-address=permanent", "off", True)):
            with self.assertRaises(EngineError, msg=repr((wifi, ethernet, scan))):
                self.engine.set_mac_policy(wifi, ethernet, scan)
        self.assertEqual((self.log, self.mac.text), ([], None))

    def test_addresses_given_on_request_outlast_a_change_of_policy(self):
        self.given(generations={WIFI: ("wifi", T[3])})
        self.engine.set_mac_policy("random", "per-boot", True)
        self.engine.set_mac_policy("per-boot", "per-boot", True)
        self.assertEqual(self.written()["generations"], {WIFI: ("wifi", T[3])})

    def test_a_file_somebody_edited_is_not_replaced(self):
        self.given()
        self.mac.text += "\n[connection-mine]\nipv6.ip6-privacy=2\n"
        before = self.mac.text
        with self.assertRaisesRegex(EngineError, "99-privacy-os-mac.conf.*by hand"):
            self.engine.set_mac_policy("random", "random", True)
        self.assertEqual((self.mac.text, self.log), (before, []))

    def test_a_file_that_cannot_be_written_is_reported_and_networkmanager_left_alone(self):
        self.mac.write_error = "[Errno 30] Read-only file system"
        with self.assertRaisesRegex(EngineError, "Read-only file system"):
            self.engine.set_mac_policy("random", "random", True)
        self.assertEqual(self.log, [])


class ANetworkManagerThatHasNotHeard(MacCase):
    """The file is written; whether NetworkManager has read it is another matter. That is
    said in the answer to the request — and not kept, to be acted on later: a third
    independent read found that telling NetworkManager again on the service's rounds was
    still the service doing something by itself, long after anybody had asked."""

    def test_not_running_it_reads_the_policy_when_it_starts_and_that_is_said(self):
        self.mac.running = False
        notes = self.engine.set_mac_policy("random", "random", True)
        self.assertRegex(" ".join(notes), "NetworkManager is not running")
        self.assertIsNotNone(self.mac.text)

    def test_one_that_does_not_confirm_does_not_undo_the_change_and_that_is_said(self):
        # Not "could not be told": it may well have read it and been slow to say so.
        self.mac.reload = lambda: (_ for _ in ()).throw(RuntimeError("Timeout was reached"))
        notes = self.engine.set_mac_policy("random", "random", True)
        self.assertRegex(" ".join(notes), r"did not confirm that it has read the policy \(Timeout was reached\)")
        self.assertEqual(self.written()["wifi"], "random")

    def test_it_is_not_told_again_later_and_the_status_keeps_no_word_of_it(self):
        self.mac.running = False
        self.engine.set_mac_policy("random", "random", True)
        del self.log[:]
        for seconds in (3, 30, 300, 7200):
            self.later(seconds)
        self.assertEqual((self.log, self.notice()), ([], ""))

    def test_where_addresses_are_drawn_it_is_not_asked_to_reconnect_before_it_has_heard(self):
        """Found by the first read: it reconnected at once and announced a new address, while
        NetworkManager still had the configuration without the policy. Whether it has the
        policy is asked every time: this service does not know it of an earlier run of itself."""
        self.given("random", "random")
        self.mac.running = False
        notes = self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.log, ["nm:reload"])
        self.assertRegex(" ".join(notes), "NetworkManager is not running")
        self.mac.running = True
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.log[-2:], ["nm:reload", f"nm:reactivate:{WIFI}"])

    def test_where_they_are_derived_it_is_not_asked_to_reconnect_either_and_what_was_written_is_said(self):
        # It would reconnect with the address it had: an interruption for nothing.
        self.given("per-connection", "per-boot")
        self.mac.running = False
        notes = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertEqual(self.log, ["mac:write", "nm:reload"])
        self.assertRegex(notes, "NetworkManager is not running")
        self.assertRegex(notes, "written")
        self.assertRegex(notes, "was not reconnected")

    def test_nothing_is_said_of_what_an_interface_will_do_before_networkmanager_has_the_policy(self):
        """Found by the third read: three answers were given without telling it at all."""
        self.given("random", "random")
        self.mac.running = False
        for name, change in ((WIRED, {}), (WIFI, {"user_only": "its password is kept by your session"})):
            self.mac.devices[name].update(change)
            del self.log[:]
            notes = " ".join(self.engine.regenerate_mac(name))
            self.assertEqual(self.log, ["nm:reload"], name)
            self.assertRegex(notes, "NetworkManager is not running", name)
            self.assertNotRegex(notes, "draws a new address", name)


class TheStatus(MacCase):
    def test_no_file_means_no_policy_of_ours(self):
        status = self.engine.status()
        self.assertEqual((status["mac_randomization"], status["mac_wifi"], status["mac_ethernet"]),
                         ("off", "off", "off"))

    def test_with_no_file_scanning_is_as_the_other_files_say(self):
        """Found by the read: reported as "no", the first change made from the window wrote
        that "no" into the file read last — over a "yes" somebody had set elsewhere."""
        self.assertIs(self.engine.status()["mac_scan"], False)
        self.mac.scanning = True
        self.assertIs(self.engine.status()["mac_scan"], True)
        self.mac.scan_default = lambda: (_ for _ in ()).throw(OSError("Input/output error"))
        self.assertEqual(self.engine.status()["mac_randomization"], "unknown")

    def test_it_says_what_the_file_says(self):
        self.given("per-connection", "random", True)
        status = self.engine.status()
        self.assertEqual((status["mac_randomization"], status["mac_wifi"], status["mac_ethernet"],
                          status["mac_scan"]), ("on", "per-connection", "random", True))

    def test_one_kind_of_interface_left_alone_is_partial(self):
        self.given("per-connection", "off", True)
        self.assertEqual(self.engine.status()["mac_randomization"], "partial")
        self.given("off", "off", True)
        self.assertEqual(self.engine.status()["mac_randomization"], "off")

    def test_a_file_that_is_not_ours_is_unknown_never_on(self):
        self.mac.text = "[connection]\nwifi.cloned-mac-address=random\n"
        status = self.engine.status()
        self.assertEqual((status["mac_randomization"], status["mac_wifi"], status["mac_ethernet"]),
                         ("unknown", "", ""))

    def test_a_part_that_fails_while_reading_does_not_take_the_status_down(self):
        self.mac.policy = lambda: (_ for _ in ()).throw(OSError("Input/output error"))
        self.assertEqual(self.engine.status()["mac_randomization"], "unknown")


class ANewAddressForOneInterface(MacCase):
    def test_where_addresses_are_stable_it_gets_a_token_of_its_own_and_is_reconnected(self):
        self.given("per-connection", "per-boot")
        notes = self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.written()["generations"], {WIFI: ("wifi", T[0])})
        self.assertEqual(self.log, ["mac:write", "nm:reload", f"nm:reactivate:{WIFI}"])
        self.assertRegex(" ".join(notes), "is being reconnected")
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.written()["generations"], {WIFI: ("wifi", T[1])})

    def test_what_is_said_at_once_is_what_was_asked_not_what_came_of_it(self):
        self.given("per-connection", "per-boot")
        said = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertNotRegex(said, "(has|with) a new address")
        self.assertIn("interrupted", said)

    def test_the_policy_itself_stays_as_it_was(self):
        self.given("per-boot", "random", False, {WIRED: ("ethernet", T[5])})
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.written(), {"wifi": "per-boot", "ethernet": "random", "scan": False,
                                          "generations": {WIRED: ("ethernet", T[5]), WIFI: ("wifi", T[0])}})

    def test_where_addresses_are_drawn_nothing_is_written_and_it_is_reconnected(self):
        """NetworkManager is asked to read its configuration first all the same: whether it
        has the policy at all is not something this service can know of an earlier run of
        itself (found by the second read), and without it the address would stay."""
        self.given("random", "random")
        written = self.mac.text
        self.engine.regenerate_mac(WIFI)
        self.assertEqual((self.log, self.mac.text), (["nm:reload", f"nm:reactivate:{WIFI}"], written))

    def test_a_connection_only_its_user_can_connect_is_not_reconnected_by_the_service(self):
        """Found by the second read. The service is root. NetworkManager asks for a password
        kept in somebody's session only of that somebody; and a connection of one user's
        alone, connected by root, is no longer bound to that user being logged in. Either
        way the user reconnects, not the service — and is told so."""
        self.given("per-connection", "per-boot")
        self.mac.devices[WIFI].update(user_only="its password is kept by your session, not by NetworkManager")
        notes = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertEqual(self.log, ["mac:write", "nm:reload"])
        self.assertEqual(self.written()["generations"], {WIFI: ("wifi", T[0])})
        self.assertRegex(notes, "kept by your session")
        self.assertRegex(notes, "[Dd]isconnect and connect")
        self.given("random", "random")
        del self.log[:]
        notes = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertEqual(self.log, ["nm:reload"])
        self.assertRegex(notes, "[Dd]isconnect and connect")

    def test_an_answer_that_takes_too_long_is_not_called_a_refusal(self):
        """Found by the second read: NetworkManager may still carry it out."""
        self.given("per-connection", "per-boot")
        self.mac.reactivate_error = "NetworkManager did not answer in time"
        notes = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertRegex(notes, "did not answer in time")
        self.assertRegex(notes, "may still")

    def test_a_reconnection_that_was_never_asked_for_is_not_called_slow(self):
        """Found by the third read: "it may still do so" was said of a request that, for want
        of time, was never made."""
        self.given("per-connection", "per-boot")
        self.mac.reactivate_error = ("NetworkManager was not asked: the time for this operation was "
                                     "used up by its earlier answers")
        notes = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertRegex(notes, "was not asked to reconnect")
        self.assertNotRegex(notes, "may still")
        self.assertRegex(notes, "[Dd]isconnect and connect")

    def test_all_the_requests_of_one_operation_share_one_time_limit(self):
        """Found by the second read: each request had its own, and one operation held the
        service's only thread for seven seconds."""
        self.given("per-connection", "per-boot")
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.mac.operations, 1)
        self.engine.set_mac_policy("random", "random", True)
        self.assertEqual(self.mac.operations, 2)

    def test_an_interface_that_is_not_connected_is_not_connected_for_it(self):
        self.given("per-connection", "per-boot")
        notes = self.engine.regenerate_mac(WIRED)
        self.assertEqual(self.written()["generations"], {WIRED: ("ethernet", T[0])})
        self.assertEqual(self.log, ["mac:write", "nm:reload"])
        self.assertRegex(" ".join(notes), "next time it connects")
        self.assertRegex(" ".join(notes), "unless the saved connection")

    def test_not_connected_and_drawn_at_random_there_is_nothing_more_to_do_and_that_is_said(self):
        self.given("random", "random")
        written = self.mac.text
        notes = self.engine.regenerate_mac(WIRED)
        self.assertEqual((self.log, self.mac.text), (["nm:reload"], written))
        self.assertRegex(" ".join(notes), "every time it connects")

    def test_in_radio_silence_nothing_is_brought_up_and_the_reason_given_is_that(self):
        self.given("per-connection", "per-boot")
        self.engine.set_mode("silent")
        self.engine.confirm_change()
        del self.log[:]
        notes = self.engine.regenerate_mac(WIFI)         # NetworkManager may still call it connected
        self.assertEqual(self.log, ["mac:write", "nm:reload"])
        self.assertIn("Radio Silence", " ".join(notes))
        self.given("random", "random")
        del self.log[:]
        notes = self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.log, ["nm:reload"])
        self.assertIn("Radio Silence", " ".join(notes))
        self.assertNotIn("is not connected", " ".join(notes))

    # ── what it refuses, before anything is written or anybody reconnected ──
    def refused(self, name, pattern):
        before = self.mac.text
        with self.assertRaisesRegex(EngineError, pattern):
            self.engine.regenerate_mac(name)
        self.assertEqual((self.log, self.mac.text), ([], before))

    def test_randomisation_switched_off_for_that_kind(self):
        self.given("off", "per-boot")
        self.refused(WIFI, "off for Wi-Fi")

    def test_no_policy_at_all(self):
        self.refused(WIFI, "off for Wi-Fi")

    def test_an_adapter_networkmanager_does_not_manage(self):
        # The specification: adapters used by monitoring applications are not interfered with.
        self.given("per-connection", "per-boot")
        self.refused(MONITOR, "not managed by NetworkManager")

    def test_an_interface_something_else_configured(self):
        """Found by the read: NetworkManager calls it managed and connected; asked to
        connect it again, it would have taken the interface over."""
        self.given("per-connection", "per-connection")
        self.refused(DOCKER, "configured by something other than NetworkManager")

    def test_an_adapter_networkmanagers_configuration_exempts_from_address_changes(self):
        """Found by the read: such an adapter keeps its address whatever the policy says —
        its exception is repeated ahead of the policy on purpose. It was reconnected for
        nothing and reported as having a new address."""
        self.given("per-connection", "per-boot")
        self.mac.exemptions[WIFI] = True
        self.refused(WIFI, "exempt")

    def test_where_it_cannot_be_told_whether_it_is_exempt_it_goes_on(self):
        self.given("per-connection", "per-boot")
        self.mac.exemptions[WIFI] = None
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.log[-1], f"nm:reactivate:{WIFI}")

    def test_a_saved_connection_with_an_address_of_its_own(self):
        # The policy is a default; what the connection in use sets itself comes first.
        self.given("per-connection", "per-boot")
        self.mac.devices[WIFI].update(own_address="permanent")
        self.refused(WIFI, r"home.*sets its own address \(permanent\)")
        self.given("random", "random")
        self.refused(WIFI, "sets its own address")

    def test_a_saved_connection_that_sets_what_addresses_are_derived_from(self):
        self.given("per-connection", "per-boot")
        self.mac.devices[WIFI].update(own_stable_id=True)
        self.refused(WIFI, "home.*derived from")
        # Where addresses are drawn at random that setting plays no part.
        self.given("random", "random")
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.log, ["nm:reload", f"nm:reactivate:{WIFI}"])

    def test_a_tunnel_or_a_bridge(self):
        self.given("per-connection", "per-boot")
        self.refused(TUNNEL, "Wi-Fi and Ethernet")

    def test_a_name_that_is_no_interface_here(self):
        self.given("per-connection", "per-boot")
        for name in ("wlan9", "", None, "wlp2s0\n[main]", ["wlp2s0"], "../wlp2s0"):
            with self.assertRaises(EngineError, msg=repr(name)):
                self.engine.regenerate_mac(name)
        self.assertEqual(self.log, [])

    def test_an_interface_networkmanager_does_not_know(self):
        self.given("per-connection", "per-boot")
        del self.mac.devices[WIFI]
        self.refused(WIFI, "not managed by NetworkManager")

    def test_a_file_somebody_edited(self):
        self.given()
        self.mac.text += "\n[connection-mine]\nipv6.ip6-privacy=2\n"
        self.refused(WIFI, "by hand")

    def test_a_file_that_cannot_be_written_means_no_reconnection_either(self):
        self.given("per-connection", "per-boot")
        self.mac.write_error = "No space left on device"
        self.refused(WIFI, "No space left")

    def test_a_reconnection_networkmanager_refuses_is_reported_with_what_did_happen(self):
        self.given("per-connection", "per-boot")
        self.mac.reactivate_error = "Connection 'home' is not available on device wlp2s0"
        with self.assertRaisesRegex(EngineError, "not available on device.*next time it connects"):
            self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.written()["generations"], {WIFI: ("wifi", T[0])})

    def test_an_interface_that_changed_its_kind_is_recorded_as_what_it_is_now(self):
        # The same name on another adapter (a USB Ethernet adapter named like an earlier Wi-Fi one).
        self.given("per-connection", "per-boot", generations={WIRED: ("wifi", T[6])})
        self.engine.regenerate_mac(WIRED)
        self.assertEqual(self.written()["generations"], {WIRED: ("ethernet", T[0])})

    def test_interfaces_that_no_longer_exist_make_room_before_the_file_is_full(self):
        gone = {f"usb{number}": ("ethernet", T[7]) for number in range(macpolicy.MAX_REGENERATED)}
        self.given("per-connection", "per-boot", generations=gone)
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.written()["generations"], {WIFI: ("wifi", T[0])})

    def test_a_token_is_never_one_this_file_already_holds(self):
        self.given("per-connection", "per-boot", generations={WIRED: ("ethernet", T[0]), WIFI: ("wifi", T[1])})
        self.engine.regenerate_mac(WIFI)
        self.assertEqual(self.written()["generations"][WIFI], ("wifi", T[2]))


class NothingLaterByItself(MacCase):
    """Found by a second independent read: 40 seconds after a request the service looked
    again and, if the interface was not back, put the old address back and connected it
    once more — from the picture it had at the request. After the user had disconnected,
    switched the interface off, or closed the lid."""

    def test_after_a_request_the_service_does_nothing_more_about_it(self):
        self.given("per-connection", "per-boot")
        self.engine.regenerate_mac(WIFI)
        written = self.mac.text
        del self.log[:]
        for seconds in (3, 40, 45, 300, 7200):
            self.later(seconds)
        self.assertEqual((self.log, self.mac.text, self.notice()), ([], written, ""))

    def test_nor_after_the_interface_was_switched_off_or_the_mode_changed(self):
        self.given("per-connection", "per-boot")
        self.engine.regenerate_mac(WIFI)
        del self.log[:]
        self.engine.set_interface_enabled(WIFI, False)
        self.engine.set_mode("local")
        self.engine.confirm_change()
        self.later(45)
        self.assertEqual([entry for entry in self.log if entry.startswith(("nm:", "mac:"))], [])

    def test_what_is_said_at_once_promises_nothing_about_later(self):
        self.given("per-connection", "per-boot")
        said = " ".join(self.engine.regenerate_mac(WIFI))
        self.assertNotIn("status says", said)
        self.assertIn("MAC Randomization page", said)       # where the address in use is shown


if __name__ == "__main__":
    unittest.main()
