"""Audit report: whose session it describes, the baseline, and who may read it."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import ROOT  # noqa: F401
from privacyos import report

FACTS = {"available": True, "user": "alice"}
NO_SESSION = {"available": False, "reason": "no desktop user session to inspect"}


class Snapshot(unittest.TestCase):
    def test_snapshot_names_the_audited_session(self):
        data = report.snapshot([], [], FACTS)
        self.assertEqual(data["session"], {"audited": True, "user": "alice", "reason": None})

    def test_snapshot_says_why_no_session_was_audited(self):
        data = report.snapshot([], [], NO_SESSION)
        self.assertEqual(data["session"]["audited"], False)
        self.assertIn("no desktop user", data["session"]["reason"])

    def test_markdown_states_whose_session_was_audited(self):
        data = report.with_baseline(report.snapshot([], [], FACTS), None)
        self.assertIn("Desktop session audited: alice", report.render_markdown(data))

    def test_markdown_warns_when_no_session_was_audited(self):
        data = report.with_baseline(report.snapshot([], [], NO_SESSION), None)
        text = report.render_markdown(data)
        self.assertIn("Desktop session audited: none", text)
        self.assertIn("no desktop user session to inspect", text)


class Baseline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        patcher = mock.patch.object(report, "state_dir", lambda: self.dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_first_run_records_the_baseline(self):
        self.assertTrue(report.save_baseline_if_missing(report.snapshot([], [], FACTS)))
        self.assertEqual(report.load_baseline()["session"]["user"], "alice")

    def test_an_existing_baseline_is_kept(self):
        report.save_baseline_if_missing(report.snapshot([], [], FACTS))
        later = report.snapshot([], [], {"available": True, "user": "bob"})
        self.assertFalse(report.save_baseline_if_missing(later))
        self.assertEqual(report.load_baseline()["session"]["user"], "alice")

    def test_a_baseline_recorded_without_session_facts_is_superseded(self):
        # Reports before schema 2 audited root's session under sudo.
        old = {"generated": "2026-12-10T12:30:46-0500", "privileged": True, "components": []}
        (self.dir / "baseline.json").write_text(json.dumps(old))
        self.assertTrue(report.save_baseline_if_missing(report.snapshot([], [], FACTS)))
        self.assertEqual(report.load_baseline()["schema"], report.SCHEMA)
        kept = list(self.dir.glob("baseline.superseded-*.json"))
        self.assertEqual(len(kept), 1)
        self.assertEqual(json.loads(kept[0].read_text()), old)


class Access(unittest.TestCase):
    def test_a_users_own_reports_stay_private(self):
        self.assertEqual(report.access(euid=1000, admin_gid=4), (0o700, 0o600, None))

    def test_root_reports_are_readable_by_the_admin_group(self):
        self.assertEqual(report.access(euid=0, admin_gid=4), (0o750, 0o640, 4))

    def test_root_reports_stay_root_only_without_an_admin_group(self):
        self.assertEqual(report.access(euid=0, admin_gid=None), (0o700, 0o600, None))

    def test_written_files_carry_the_private_mode_for_a_user(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(report, "state_dir", lambda: Path(tmp)), \
                mock.patch.object(report.services, "gather_user_facts", lambda c: NO_SESSION), \
                mock.patch.object(report.services, "audit", lambda c, facts=None: []), \
                mock.patch.object(report.services, "unclassified_units", lambda c, facts=None: []):
            markdown, data, _ = report.write_report()
            for path in (markdown, data, Path(tmp) / "baseline.json"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600, path.name)


if __name__ == "__main__":
    unittest.main()
