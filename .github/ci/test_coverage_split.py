"""Offline checks for the coverage split helper (owner entry 311); no product tests run."""
import json
import pathlib
import re
import tempfile
import unittest

import coverage_split
import race

NAME = race.MODULE + coverage_split.PACKAGE[2:]


def discovery(roots):
    items = [{"Action": "start"}, *({"Action": "output", "Output": r + "\n"} for r in roots),
             {"Action": "output", "Output": "ok  \t" + NAME + "\t1.001s\n"}, {"Action": "pass"}]
    return "".join(json.dumps({"Package": NAME, **item}) + "\n" for item in items)


ROOTS = [*race.FACTORY_SLOW_ROOTS, *("TestToy%02d" % i for i in range(30)), "ExampleToy"]


class CoverageSplitTests(unittest.TestCase):
    def test_parts_cover_every_root_exactly_once(self):
        one = coverage_split.assigned_roots(discovery(ROOTS), "fp-1")
        two = coverage_split.assigned_roots(discovery(ROOTS), "fp-2")
        self.assertFalse(set(one) & set(two))
        self.assertEqual(sorted(one + two), sorted(ROOTS))
        slow = set(race.FACTORY_SLOW_ROOTS)
        self.assertEqual(len(slow & set(one)), 1)
        self.assertEqual(len(slow & set(two)), 2)

    def test_part_selector_matches_only_its_roots(self):
        one = coverage_split.assigned_roots(discovery(ROOTS), "fp-1")
        selector = re.compile(race.partition_selector(one).removeprefix("-run="))
        self.assertEqual({r for r in ROOTS if selector.fullmatch(r)}, set(one))

    def test_bad_discovery_is_refused(self):
        with self.assertRaises(ValueError):
            coverage_split.assigned_roots(discovery(ROOTS[:1]), "fp-1")
        with self.assertRaises(ValueError):
            coverage_split.assigned_roots(discovery(ROOTS).replace('"pass"', '"fail"'), "fp-1")

    def test_group_index_sets_are_a_partition(self):
        indexes = sorted(i for group in coverage_split.FP_GROUPS.values() for i in group)
        self.assertEqual(indexes, list(range(race.FACTORY_PARTITION_COUNT)))

    def test_merge_sums_identical_blocks_and_keeps_others(self):
        a = "mode: atomic\nm/p/a.go:1.1,2.2 3 0\nm/p/a.go:3.1,4.2 1 5\n"
        b = "mode: atomic\nm/p/a.go:1.1,2.2 3 2\nm/q/b.go:1.1,1.9 2 0\n"
        self.assertEqual(coverage_split.merge_profiles([a, b]),
                         "mode: atomic\nm/p/a.go:1.1,2.2 3 2\nm/p/a.go:3.1,4.2 1 5\nm/q/b.go:1.1,1.9 2 0\n")

    def test_merge_refuses_mode_statement_and_format_mismatch(self):
        good = "mode: atomic\nm/p/a.go:1.1,2.2 3 0\n"
        for bad in ("mode: set\nm/p/a.go:1.1,2.2 3 0\n", "mode: atomic\nm/p/a.go:1.1,2.2 4 1\n",
                    "mode: atomic\nnot a block\n", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                coverage_split.merge_profiles([good, bad])

    def test_merge_reports_failed_or_missing_parts(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            for part, code in (("other", 0), ("fp-1", 1)):
                (root / part).mkdir()
                (root / part / "receipt.json").write_text(json.dumps({"part": part, "exit": code, "errors": []}))
                (root / part / "go-test-coverage.json").write_text("{}\n")
                (root / part / "coverage.out").write_text("mode: atomic\n" + race.MODULE + "x/a.go:1.1,2.2 1 1\n")
            errors = coverage_split.merge(root, ["./x"], root / "merged.out", root / "tests.json")
            self.assertTrue(any(e.startswith("fp-1: exit 1") for e in errors))
            self.assertTrue(any(e.startswith("fp-2:") for e in errors))
            self.assertTrue((root / "merged.out").read_text().startswith("mode: atomic\n"))

    def test_clean_merge_has_no_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            for part in coverage_split.PARTS:
                (root / part).mkdir()
                (root / part / "receipt.json").write_text(json.dumps({"part": part, "exit": 0, "errors": []}))
                (root / part / "go-test-coverage.json").write_text("{}\n")
                (root / part / "coverage.out").write_text("mode: atomic\n" + race.MODULE + "x/a.go:1.1,2.2 1 1\n")
            self.assertEqual(coverage_split.merge(root, ["./x"], root / "m.out", root / "t.json"), [])
            self.assertEqual((root / "m.out").read_text(), "mode: atomic\n" + race.MODULE + "x/a.go:1.1,2.2 1 3\n")
            self.assertEqual((root / "t.json").read_text(), "{}\n" * 3)

    def test_workflow_parts_and_merge_are_wired(self):
        text = (pathlib.Path(__file__).resolve().parents[1] / "workflows/drwa-ci.yml").read_text()
        job = text.split("  coverage-tests:\n", 1)[1].split("\n  coverage:\n", 1)[0]
        self.assertIn("part: [other, fp-1, fp-2]", job)
        self.assertIn("python3 -B .github/ci/coverage_split.py run --part", job)
        merge = text.split("\n  coverage:\n", 1)[1].split("\n  race:\n", 1)[0] if "\n  race:\n" in text.split("\n  coverage:\n", 1)[1] else text.split("\n  coverage:\n", 1)[1]
        self.assertIn("needs: coverage-tests", merge)
        self.assertIn("python3 -B .github/ci/coverage_split.py merge", merge)
        self.assertIn("-profile coverage.out", merge)


if __name__ == "__main__":
    unittest.main()
