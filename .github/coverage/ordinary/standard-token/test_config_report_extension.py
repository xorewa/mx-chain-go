"""Exact ordinary configuration/representation producer and reader agreement."""
import copy
import json
import tempfile
from pathlib import Path
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class ConfigReportExtensionTests(unittest.TestCase):
    def test_full_new_statement_weights_and_exact_roots(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        expected = {"LoadEconomicsConfig": 5, "LoadPreferencesConfig": 5,
                    "LoadExternalConfig": 5, "LoadRatingsConfig": 5, "LoadGasScheduleConfig": 10,
                    "ConvertTimeStampSecToMs": 1, "ConvertTimeStampMsToSec": 1,
                    "GetHeaderTimestamps": 4, "PrepareTimestampBasedOnHeaderData": 9,
                    "computeTimestampsForRound": 5, "NewAlteredAccountsProvider": 4,
                    "checkArgAlteredAccountsProvider": 9, "newTokensProcessor": 1}
        self.assertEqual(expected, {f["name"]: sum(b["statements"] for b in f["blocks"])
                                    for f in functions[421:]})
        self.assertEqual((434, 5167), (len(functions), sum(
            b["statements"] for f in functions for b in f["blocks"])))
        self.assertEqual(d.CONFIG_REPORT_REVIEW, a.CONFIG_REPORT_REVIEW)
        self.assertEqual(d.CONFIG_REPORT_REVIEW, manifest["ordinary_config_report_review"])
        self.assertEqual(14, sum(len(v["roots"]) for v in d.CONFIG_REPORT_REVIEW.values()))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "sample.go"
            fixture.write_text("package sample\n")
            manifest["files"] = {"sample.go": d.digest(fixture.read_bytes())}
            roots, valid = a.selector_lock(root, manifest)
            self.assertTrue(valid)
            for pkg, extension in d.CONFIG_REPORT_REVIEW.items():
                row = next(p for p in manifest["packages"] if p["package"] == pkg)
                added = extension["roots"]
                self.assertEqual(added, row["ordinary_config_report_roots"])
                self.assertEqual(added, d.selection_groups(manifest, row)[-1][0][-len(added):])
                self.assertEqual(added, roots[a.report.NODE + "/" + pkg][-len(added):])
                changed = copy.deepcopy(manifest)
                bad = next(p for p in changed["packages"] if p["package"] == pkg)
                bad["ordinary_config_report_roots"] = added[:-1]
                self.assertEqual(({}, False), a.selector_lock(root, changed))
                with self.assertRaises(ValueError):
                    d.selection_groups(changed, bad)
