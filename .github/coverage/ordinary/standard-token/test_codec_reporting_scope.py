"""Synthetic contract for complete ordinary history, supply and user codec scope."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import attribution as a
from test_esdt_selector_provenance import d, ORDINARY


class CodecReportingScopeTests(unittest.TestCase):
    def test_full_file_weights_and_prior_proposal_transfer(self):
        active = json.loads((ORDINARY / "node-direct-r25.json").read_bytes())["functions"]
        proposed = json.loads((ORDINARY / "standard-token/representation-proposals.json").read_bytes())["functions"]
        files = {
            "dblookupext/miniblockMetadata.pb.go": 556,
            "dblookupext/epochByHash.pb.go": 186,
            "dblookupext/resultsHashesByTxHash.pb.go": 409,
            "dblookupext/esdtSupply/supplyESDT.pb.go": 322,
            "dblookupext/esdtSupply/processedBlockNonce.pb.go": 186,
            "state/accounts/userAccountData.pb.go": 506,
        }
        for name, expected in files.items():
            with self.subTest(name=name):
                rows = [f for f in active if f["source"] == name]
                self.assertEqual(expected, sum(b["statements"] for f in rows for b in f["blocks"]))
        roster = json.loads((ORDINARY / "standard-token/roster.json").read_bytes())
        blocks = a.report.census(active[:393], roster["node"])
        self.assertEqual(4823, sum(blocks.values()))
        self.assertEqual(4662, sum(a.report.census(active[:360], roster["node"]).values()))
        self.assertEqual(4238, sum(a.report.census(active[:307], roster["node"]).values()))
        all_blocks = a.report.census(active[:393] + proposed, roster["node"] + roster["common"])
        self.assertEqual(4834, sum(all_blocks.values()))
        self.assertTrue(all(f["source"] not in files for f in proposed))

    def test_exact_reviewed_root_roster_producer_reader_agree(self):
        manifest = json.loads((ORDINARY / "node-direct-race/selectors-r28.json").read_bytes())
        manifest.pop("z4_ordinary_successor_review")  # Preserve the exact historical selector assertion.
        manifest.pop("z4_ordinary_review", None)  # Historical selector projection; full extension tested separately.
        expected_counts = {"dblookupext": 25, "dblookupext/esdtSupply": 12, "state/accounts": 14}
        self.assertEqual(expected_counts, {p: v["roots"] for p, v in d.CODEC_REVIEWS.items()})
        self.assertEqual(d.CODEC_REVIEWS, a.CODEC_REVIEWS)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "sample.go"
            sample.write_text("package sample\n")
            census = root / ".github/coverage/ordinary/node-direct-r25.json"
            census.parent.mkdir(parents=True)
            census.write_text("{}\n")
            manifest["files"] = {"sample.go": hashlib.sha256(sample.read_bytes()).hexdigest()}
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
            self.assertEqual(9, len([p for p in calls if p not in d.NOMINAL_AREA_REVIEWS and p not in {"state", "process/economics", "node/external/transactionAPI", "outport/process/transactionsfee"}]))
            for p, count in expected_counts.items():
                with self.subTest(package=p):
                    entry = next(x for x in manifest["packages"] if x["package"] == p)
                    expected = entry["roots"] + entry.get("supplemental_roots", [])
                    self.assertEqual(count, len(set(expected)))
                    expected += entry["ordinary_config_report_roots"]
                    self.assertEqual([(expected, None)], calls[p])
                    self.assertEqual(expected, roots[a.report.NODE + "/" + p])
