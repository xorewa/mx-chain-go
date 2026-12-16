"""Frozen SP2-18.1 battery driver contract tests (no broad suite starts)."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import sp218_inherited_battery as battery


class BatteryPlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.roster = [{"package": "./node", "group": "unit",
                        "roots": ["TestOne", "TestWaitForSignal"]}]
        self.order = []
        for ordinal, mode in enumerate(("normal", "race"), 1):
            selector = battery.selector(self.roster[0]["roots"])
            self.order.append({"pair_order": str(ordinal), "mode": mode,
                               "group": "unit", "package": "./node",
                               "roots": "2", "selector_sha256": hashlib.sha256(
                                   selector.encode()).hexdigest(),
                               "side_order": "reference then candidate",
                               "action": "run both"})

    def test_exact_pair_order_and_mode_flags(self):
        plan = battery.build_plan(self.roster, self.order, "a" * 40)
        self.assertEqual([r["side"] for r in plan],
                         ["reference", "candidate", "reference", "candidate"])
        self.assertEqual([r["mode"] for r in plan],
                         ["normal", "normal", "race", "race"])
        self.assertNotIn("-race", plan[0]["argv"])
        self.assertIn("-race", plan[2]["argv"])
        self.assertIn("-skip=^TestWaitForSignal$", plan[2]["argv"])
        self.assertEqual(plan[0]["argv"][-1], "./node")

    def test_roster_drift_refused(self):
        self.order[0]["selector_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "selector digest"):
            battery.build_plan(self.roster, self.order, "a" * 40)

    def test_duplicate_or_missing_pair_refused(self):
        with self.assertRaisesRegex(ValueError, "paired mode roster"):
            battery.build_plan(self.roster, self.order[:1], "a" * 40)
        with self.assertRaisesRegex(ValueError, "duplicate pair"):
            battery.build_plan(self.roster, self.order[:1] * 2, "a" * 40)

    def test_exact_pins_and_clean_inputs_required(self):
        with self.assertRaisesRegex(ValueError, "reference pin"):
            battery.build_plan(self.roster, self.order, "a" * 40, "c" * 40)
        with self.assertRaisesRegex(ValueError, "candidate pin"):
            battery.build_plan(self.roster, self.order, "")

    def test_readonly_plan_output_has_no_execution_credit(self):
        plan = battery.build_plan(self.roster, self.order, "a" * 40)
        record = json.loads(battery.encode_plan(plan))
        self.assertEqual(record["status"], "PLANNED_ONLY")
        self.assertEqual(len(record["commands"]), 4)


class CheckoutIsolationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "repo"
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        (self.repo / "fixture.txt").write_text("native fixture\n")
        self.git("add", "fixture.txt")
        self.git("-c", "user.name=xorewa", "-c", "user.email=contact@dharitri.org",
                 "-c", "commit.gpgsign=false", "commit", "-q", "-m", "scratch fixture")
        self.pin = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("switch", "--detach", "HEAD")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args],
                              check=True, text=True, capture_output=True)

    def test_detached_private_checkout_accepted(self):
        battery.checked_checkout(self.repo, self.pin)

    def test_branch_checkout_refused_even_at_same_pin(self):
        self.git("switch", "-c", "same-pin-branch")
        with self.assertRaisesRegex(ValueError, "detached HEAD"):
            battery.checked_checkout(self.repo, self.pin)

    def test_symlinked_objects_refused(self):
        objects = self.repo / ".git" / "objects"
        store = self.base / "shared-objects"
        objects.rename(store)
        objects.symlink_to(store, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "object directory"):
            battery.checked_checkout(self.repo, self.pin)

    def test_alternates_file_refused(self):
        alternates = self.repo / ".git" / "objects" / "info" / "alternates"
        alternates.write_text("\n")
        with self.assertRaisesRegex(ValueError, "alternates"):
            battery.checked_checkout(self.repo, self.pin)

    def test_two_arms_cannot_reuse_one_checkout(self):
        with patch.object(battery, "REFERENCE", self.pin):
            with self.assertRaisesRegex(ValueError, "independent checkout"):
                battery.checked_pair_checkouts(self.repo, self.pin, self.repo)


if __name__ == "__main__":
    unittest.main()
