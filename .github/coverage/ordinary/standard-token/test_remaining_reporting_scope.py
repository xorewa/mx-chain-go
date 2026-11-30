"""Inert contract for additional reviewed representation/reporting slices."""
import json
from pathlib import Path
import tempfile
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class RemainingReportingTests(unittest.TestCase):
    def test_complete_new_slice_denominators(self):
        functions = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        weights = {
            "state/codeEntry.pb.go": 225,
            "process/economics/gasConfigHandler.go": 114,
            "node/external/transactionAPI/apiTransactionProcessor.go": 13,
            "node/external/transactionAPI/apiTransactionResults.go": 18,
            "node/external/transactionAPI/unmarshaller.go": 10,
            "node/external/transactionAPI/fieldsHandler.go": 15,
            "outport/process/transactionsfee/dataHolders.go": 21,
            "node/node.go": 16,
        }
        for file, total in weights.items():
            with self.subTest(source=file):
                self.assertEqual(total, sum(b["statements"] for f in functions
                                           if f["source"] == file and f in functions[:421] for b in f["blocks"]))
        roster = json.loads((ORDINARY / "standard-token/roster.json").read_bytes())
        self.assertEqual(4823, sum(a.report.census(functions[:393], roster["node"]).values()))
        self.assertEqual(4662, sum(a.report.census(functions[:360], roster["node"]).values()))
        self.assertEqual(424, sum(b["statements"] for f in functions[307:360] for b in f["blocks"]))

    def test_exact_reviewed_producer_reader_and_stock_file_binding(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        manifest.pop("z4_ordinary_successor_review")  # Preserve the exact historical selector assertion.
        manifest.pop("z4_ordinary_review", None)  # Historical selector projection; full extension tested separately.
        counts = {"state": 6, "process/economics": 13, "node/external/transactionAPI": 11,
                  "outport/process/transactionsfee": 2, "node": 5}
        self.assertEqual(counts, d.REPORT_PACKAGE_ROOTS)
        self.assertEqual(d.REPORT_REVIEWS, a.REPORT_REVIEWS)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stock = root / "cmd/node/config/economics.toml"
            stock.parent.mkdir(parents=True)
            stock.write_text('label = "ordinary fixture"\n')
            manifest["files"] = {"cmd/node/config/economics.toml": d.digest(stock.read_bytes())}
            census = root / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["census_sha256"] = d.digest(census.read_bytes())
            calls = {}

            def runner(_root, _raw, package, roots, subtests=None):
                calls.setdefault(package, []).append((roots, subtests))
                return {d.MODULE + "/" + package + "/sample.go:1.1,2.1": (1, 1)}

            d.produce(root, root / "output", manifest, "e" * 40, runner,
                      cross_runner=lambda _root, _raw, _group, _packages, mode:
                      {d.MODULE + "/api/groups/sample.go:1.1,2.1": (1, 1)})
            manifest["census_sha256"] = a.NODE_CENSUS
            roots, valid = a.selector_lock(root, manifest)
            self.assertTrue(valid)
            self.assertEqual(35, len(calls))
            self.assertEqual(38, sum(map(len, calls.values())))
            self.assertEqual(36, sum(map(len, calls.values())) - len(d.HEALTHY_SYNC_REVIEW["groups"]))
            self.assertEqual([(g["roots"], g["subtests"]) for g in d.HEALTHY_SYNC_REVIEW["groups"]], calls["process/sync"][-2:])
            for package, count in counts.items():
                with self.subTest(package=package):
                    entry = next(p for p in manifest["packages"] if p["package"] == package)
                    expected = entry["roots"] + entry.get("supplemental_roots", [])
                    self.assertEqual(count, len(set(expected)))
                    expected += entry.get("telemetry_roots", []) + entry.get("ordinary_error_roots", []) + entry.get("ordinary_config_report_roots", [])
                    self.assertEqual([(expected, None)], calls[package])
                    self.assertEqual(expected, roots[a.report.NODE + "/" + package])
