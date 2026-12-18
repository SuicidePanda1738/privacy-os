"""The first-run assistant's facts and wording (no toolkit needed)."""

import os
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos import firstrun
from privacyos.probe.hardware import Gpu


def gpu(vendor: str, driver: str | None, name: str = "") -> Gpu:
    return Gpu(slot="0000:01:00.0", vendor=vendor, name=name or f"{vendor} card", driver=driver, boot_vga=False)


@dataclass
class Interface:
    name: str
    kind: str = "ethernet"
    link: str = "up"
    external: bool = False
    monitor_mode: bool = False
    ip4: list = field(default_factory=list)
    ip6: list = field(default_factory=list)
    model: str | None = None
    driver: str | None = None
    friendly: str = ""


class LocalNetworks(unittest.TestCase):
    def test_the_networks_of_connected_adapters_are_offered(self):
        found = firstrun.candidate_subnets([
            Interface("enp3s0", ip4=["192.168.7.20/24"], ip6=["fd00:7::20/64", "fe80::1/64"]),
            Interface("wlp2s0", kind="wifi", ip4=["10.1.2.3/16"])])
        self.assertEqual(found, ["10.1.0.0/16", "192.168.7.0/24", "fd00:7::/64"])

    def test_link_local_and_host_only_addresses_are_not_networks(self):
        found = firstrun.candidate_subnets([
            Interface("enp3s0", ip4=["169.254.3.4/16", "192.0.2.1/32"], ip6=["fe80::2/64", "2001:db8::1/128"])])
        self.assertEqual(found, [])

    def test_tunnels_bridges_and_foreign_adapters_are_not_the_local_network(self):
        found = firstrun.candidate_subnets([
            Interface("docker0", kind="bridge", ip4=["172.17.0.1/16"]),
            Interface("tailscale0", kind="vpn", ip4=["100.64.0.2/32"], external=True),
            Interface("wlan1", kind="wifi", ip4=["192.168.9.2/24"], monitor_mode=True),
            Interface("enp4s0", ip4=["192.168.8.2/24"], link="down")])
        self.assertEqual(found, [])

    def test_nothing_is_ever_approved_by_merely_being_found(self):
        # candidate_subnets only lists; approving is a separate, explicit request
        self.assertFalse(hasattr(firstrun, "approve"))

    def test_malformed_addresses_are_skipped(self):
        self.assertEqual(firstrun.candidate_subnets([Interface("x0", ip4=["not-an-address", ""])]), [])


class Marker(unittest.TestCase):
    def test_it_runs_once_per_user(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}):
            self.assertFalse(firstrun.is_done())
            firstrun.mark_done()
            self.assertTrue(firstrun.is_done())
            self.assertTrue((Path(tmp) / "privacy-os" / "first-run-done").is_file())


class Wording(unittest.TestCase):
    def pages(self, status=None, profile="production", **facts):
        base = {"status": status, "profile": profile, "interfaces": [], "gpus": [],
                "audit": None, "subnets": []}
        base.update(facts)
        return {page["key"]: page for page in firstrun.pages(base)}

    def text(self, page) -> str:
        return " ".join(page["lines"])

    def test_the_pages_come_in_a_fixed_order(self):
        keys = [p["key"] for p in firstrun.pages({"status": None, "profile": "production", "interfaces": [],
                                                  "gpus": [], "audit": None,
                                                  "subnets": []})]
        self.assertEqual(keys, ["welcome", "hardware", "network", "privacy", "finish"])

    def test_without_the_service_nothing_is_called_protected(self):
        text = self.text(self.pages(status=None)["welcome"]).lower()
        self.assertIn("not reachable", text)
        for claim in ("is protected", "is enforced", "you are safe"):
            self.assertNotIn(claim, text)

    def test_the_aim_is_stated_as_an_aim_not_as_a_fact(self):
        for status in (None, {"mode": "none", "firewall": "inactive", "enforced": False, "error": ""}):
            text = self.text(self.pages(status=status)["welcome"])
            self.assertIn("is meant to", text)
            self.assertNotIn("is set up so that nothing leaves", text)

    def test_an_enforced_mode_is_named_as_what_the_service_reports(self):
        status = {"mode": "local", "firewall": "active", "enforced": True, "error": "", "local_subnets": []}
        text = self.text(self.pages(status=status)["welcome"])
        self.assertIn("Local Network Only", text)

    def test_the_network_page_says_when_no_local_network_is_approved(self):
        status = {"mode": "local", "firewall": "active", "enforced": True, "error": "", "local_subnets": []}
        text = self.text(self.pages(status=status, subnets=["192.168.7.0/24"])["network"])
        self.assertIn("No local network is approved", text)

    def test_a_missing_graphics_driver_is_explained_not_installed(self):
        for driver in (None, "nouveau"):
            text = self.text(self.pages(gpus=[gpu("Intel", "i915"), gpu("NVIDIA", driver)])["hardware"])
            self.assertIn("maintenance window", text, driver)
            self.assertNotIn("installing now", text.lower())

    def test_a_card_that_runs_on_its_vendors_driver_gets_no_advice(self):
        text = self.text(self.pages(gpus=[gpu("Intel", "i915"), gpu("NVIDIA", "nvidia", "RTX card")])["hardware"])
        self.assertNotIn("maintenance window", text)
        self.assertNotIn("without", text)
        self.assertIn("RTX card (driver nvidia)", text)

    def test_other_graphics_hardware_gets_no_nvidia_advice(self):
        text = self.text(self.pages(gpus=[gpu("AMD", "amdgpu"), gpu("Intel", None)])["hardware"])
        self.assertNotIn("NVIDIA", text)
        self.assertIn("no driver in use", text)           # said, not hidden

    def test_adapters_are_listed_with_what_is_known_about_them(self):
        text = self.text(self.pages(interfaces=[
            Interface("wlp2s0", kind="wifi", model="Wireless 8265", driver="iwlwifi", friendly="Wi-Fi")])["hardware"])
        self.assertIn("Wireless 8265", text)
        self.assertIn("iwlwifi", text)

    def test_the_privacy_page_counts_what_the_audit_found_or_says_it_is_pending(self):
        self.assertIn("still being read", self.text(self.pages(audit=None)["privacy"]))
        audit = [{"state": "disabled"}, {"state": "running"}, {"state": "enabled"}, {"state": "not-installed"}]
        text = self.text(self.pages(audit=audit)["privacy"])
        self.assertIn("1 of 3", text)                    # restricted, of those installed

    def test_the_last_page_never_promises_silence(self):
        text = self.text(self.pages()["finish"]).lower()
        self.assertNotIn("completely silent", text)
        self.assertIn("privacy-os-check", text)


if __name__ == "__main__":
    unittest.main()
