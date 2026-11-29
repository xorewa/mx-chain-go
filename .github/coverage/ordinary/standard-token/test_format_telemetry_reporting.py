"""Inert tests for distinct ordinary parser/display selectors and joined counters."""
import json
from pathlib import Path
import tempfile
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class FormatTelemetryTests(unittest.TestCase):
    def test_full_reviewed_header_and_telemetry_weights(self):
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        for file, n, weights in (("common/common.go", 6, 62), ("state/snapshotStatistics.go", 12, 22)):
            with self.subTest(file=file):
                selected = [f for f in functions if f["source"] == file]
                self.assertEqual(n, len(selected))
                self.assertEqual(weights, sum(b["statements"] for f in selected for b in f["blocks"]))
        self.assertEqual(84, sum(b["statements"] for f in functions[360:378] for b in f["blocks"]))

    def test_disjoint_common_groups_share_shape_not_statement_weight(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        self.assertEqual(d.FORMAT_REVIEWS, a.FORMAT_REVIEWS)
        common = next(p for p in manifest["packages"] if p["package"] == "common")
        state = next(p for p in manifest["packages"] if p["package"] == "state")
        expected_display = common["display_roots"]
        self.assertEqual([([d.PARSER_ROOT], d.PARSER_SUBTESTS), (expected_display, None)],
                         d.selection_groups(manifest, common))
        self.assertEqual(6, len(expected_display))
        self.assertEqual([(state["roots"] + state["telemetry_roots"], None)],
                         d.selection_groups(manifest, state))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "sample.go"
            sample.write_text("package sample\n")
            census = root / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["files"] = {"sample.go": d.digest(sample.read_bytes())}
            manifest["census_sha256"] = d.digest(census.read_bytes())
            calls = []

            def runner(_root, raw_dir, package, roots, subtests=None):
                calls.append((package, raw_dir, roots, subtests))
                prefix = d.MODULE + "/" + package + "/sample.go"
                if package != "common":
                    return {prefix + ":1.1,2.1": (1, 1)}
                return {prefix + ":1.1,2.1": (2, 3 if subtests else 0),
                        prefix + ":2.1,3.1": (4, 0 if subtests else 5)}

            d.produce(root, root / "result", manifest, "d" * 40, runner)
            self.assertEqual(21, len(calls))
            common_calls = [row for row in calls if row[0] == "common"]
            self.assertEqual(2, len(common_calls))
            self.assertNotEqual(common_calls[0][1], common_calls[1][1])
            self.assertEqual(([d.PARSER_ROOT], d.PARSER_SUBTESTS), common_calls[0][2:])
            self.assertEqual((expected_display, None), common_calls[1][2:])
            combined = (root / "result/coverage.out").read_text().splitlines()
            common_rows = [line for line in combined if line.startswith(d.MODULE + "/common/")]
            self.assertEqual(2, len(common_rows))
            self.assertEqual(["2 3", "4 5"], [line.split(" ", 1)[1] for line in common_rows])
            manifest["census_sha256"] = a.NODE_CENSUS
            roots, valid = a.selector_lock(root, manifest)
            self.assertTrue(valid)
            self.assertEqual([d.PARSER_ROOT + "/" + child for child in d.PARSER_SUBTESTS] + expected_display,
                             roots[a.report.NODE + "/common"])
            self.assertEqual(state["roots"] + state["telemetry_roots"], roots[a.report.NODE + "/state"])
