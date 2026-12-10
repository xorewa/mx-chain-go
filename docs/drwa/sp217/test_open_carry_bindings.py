"""UQ-04 documentary carry checks; not a native oracle or model admission."""
import copy
import csv
import hashlib
import json
import os
from pathlib import Path
import unittest

from reconcile_first_consumer import validate

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ["DRWA_PROGRAMME_ROOT"])
FRESH = ROOT / "evidence/f_lanes/fresh19-sp217-close-20261210/OBLIGATIONS.tsv"
ADMIT = ROOT / "evidence/f_lanes/claude-a-sp217-slices1-14-admission-20261207/ADMISSION.txt"
T40 = ROOT / "evidence/sp1_t40_2026-10-17_codex_01/REMAINING_DESIGN_OWNER_LIST.json"
TRACKER = ROOT / "RWA/start/DRWA_SP2_Task_Tracker.md"
ARCH = ROOT / "RWA/start/RWA_Architecture_v4.2.8.md"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path):
    return json.loads(path.read_text())


class TestOpenCarryBindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = read_json(HERE / "OPEN_CARRY_BINDINGS.json")
        cls.scope = read_json(HERE / "FIRST_CONSUMER_SCOPE.json")
        cls.items = {r[0]: r[1:] for r in cls.data["items"]}

    def test_exact_open_inventory(self):
        with FRESH.open() as source:
            rows = list(csv.DictReader(source, delimiter="\t"))
        self.assertEqual(58, len(rows))
        self.assertEqual(31, len(self.data["items"]))
        self.assertEqual({r["item"] for r in rows if r["status"] == "OPEN-ENG"},
                         self.items.keys())
        self.assertEqual(31, len(self.items))
        for key, path in (("obligations", FRESH), ("admission", ADMIT), ("t40", T40)):
            self.assertEqual(self.data["basis"][key + "_sha256"], digest(path))
        self.assertFalse(self.data["native_qualification_credit"])
        self.assertFalse(self.data["independent_acceptance_credit"])

    def test_stage_and_owners(self):
        expected = {
            "STAGE": "E02 S15-01 S15-02 FINAL",
            "SOURCE": "TA-SP2-15-10-1 TA-SP2-15-10-2 TX-SP2-15-10-2",
            "OPEN-MODEL": "O-T10 O-P6",
            "ALIAS": "T43/C06 T39-T37/C4 T39-T37/C9 T44-T45/C07 T46/C05",
            "REVIEW": "T40/EXISTING-6 T40/EXISTING-20 T40/EXISTING-25 T40/EXISTING-33 T40/EXISTING-47",
            "UNRESOLVED": "T07/FORMAT",
            "RECEIVER": "T07/PS-01 T07/PS-02 T07/PS-03 T13/INGRESS T14/NATIVE T21/GAS T23/DECISIONS T38/CANDIDATE TX-SP2-15-10-1 P21 UQ08-LATER",
        }
        self.assertEqual(set(expected), {r[0] for r in self.items.values()})
        for category, ids in expected.items():
            self.assertEqual(set(ids.split()), {k for k, r in self.items.items() if r[0] == category})
        row = TRACKER.read_text().splitlines()[49]
        self.assertIn("per slice: that slice's SP2-16 dispositions", row)
        self.assertIn("just before SP2-74", row)
        self.assertIn("slice 14 Low L1", row)
        self.assertIn("Status stays IN PROGRESS until S15", row)
        self.assertEqual("SP2-40", self.items["P21"][1])
        self.assertEqual("SP2-48/49/61", self.items["TX-SP2-15-10-1"][1])
        self.assertIn("S15 stays open", ADMIT.read_text())
        fa01 = ROOT / "evidence/fa01_repair_2026-10-18_codex_RT-12/CLOSE_DATA.json"
        self.assertIn(digest(fa01), row)
        self.assert_item_owners(self.data)

    def assert_item_owners(self, data):
        actual = {r[0]: r[2] for r in data["items"]}
        expected = {
            "E02": "SP2-17", "S15-01": "SP2-17", "S15-02": "SP2-17",
            "FINAL": "coordinator",
            "TA-SP2-15-10-1": "SP2-17", "TA-SP2-15-10-2": "SP2-17",
            "TX-SP2-15-10-2": "SP2-17",
            "O-T10": "SP2-17", "O-P6": "SP2-17",
            "TX-SP2-15-10-1": "SP2-48/49/61", "P21": "SP2-40",
            "T07/FORMAT": "UNRESOLVED",
            "T07/PS-01": "T08", "T07/PS-02": "T08", "T07/PS-03": "T08",
            "T13/INGRESS": "SP2-17/22/27/29/31/32/38/67",
            "T14/NATIVE": "SP2-17/22/23/26/29/31/32/36/41/45/46/49",
            "T21/GAS": "SP2-17/22/27/29/44/45/46/53/61",
            "T23/DECISIONS": "SP2-17/22/27/32/41/42/46/52",
            "T38/CANDIDATE": "SP2-08/17/19/20/35/36/40/46/49/65/66/69",
            "UQ08-LATER": "SP2-44/67/69",
        }
        for alias, index, _, _, receivers in self.data["historical_pairs"]:
            underlying = f"T40/EXISTING-{index}"
            expected[alias] = underlying
            expected[underlying] = "/".join(receivers).replace("/SP2-", "/")
        self.assertEqual(expected, actual)

    def test_wrong_owners_rejected(self):
        # Documentary negative controls only, on detached copies of metadata.
        for item in ("S15-01", "TA-SP2-15-10-1", "O-T10"):
            with self.subTest(item=item):
                scratch = copy.deepcopy(self.data)
                next(r for r in scratch["items"] if r[0] == item)[2] = "SP2-74"
                with self.assertRaises(AssertionError):
                    self.assert_item_owners(scratch)

    def test_each_tracker_carry_occurrence_bound(self):
        lines = TRACKER.read_text().splitlines()
        terms = {"T07/FORMAT", "T07/PS", "T13/INGRESS", "T14/NATIVE",
                 "T21/GAS", "T23/DECISIONS", "T38/CANDIDATE"}
        actual = {term: [i for i, text in enumerate(lines, 1)
                         if text.startswith("| SP2-") and term in text]
                  for term in terms}
        self.assertEqual(actual, self.data["tracker_carry_rows"])
        for term in ("T13/INGRESS", "T14/NATIVE", "T21/GAS",
                     "T23/DECISIONS", "T38/CANDIDATE"):
            owners = {"SP2-" + n for n in self.items[term][1][4:].split("/")}
            cited_rows = {lines[i - 1].split("|")[1].strip() for i in actual[term]}
            self.assertLessEqual(cited_rows, owners)
        self.assertIn("Other owning typed schemas", lines[49])
        self.assertIn("MERGED INTO SP2-20", lines[60])

    def test_additional_receivers_have_exact_tracker_basis(self):
        expected = {
            "T07/PS": {53, 79}, "T13/INGRESS": {56, 63, 79, 104},
            "T14/NATIVE": {50}, "T21/GAS": {58, 63, 98},
            "T23/DECISIONS": {63, 82, 83, 86},
            "T38/CANDIDATE": {34, 51, 53, 86, 103},
        }
        actual = {}
        lines = TRACKER.read_text().splitlines()
        for term, receiver, line, duty in self.data["receiving_addenda"]:
            actual.setdefault(term, set()).add(line)
            self.assertIn(term, lines[line - 1])
            self.assertEqual(receiver, lines[line - 1].split("|")[1].strip())
            self.assertTrue(duty.strip())
        self.assertEqual(expected, actual)
        self.assertEqual(sum(map(len, expected.values())),
                         len(self.data["receiving_addenda"]))

    def test_historical_carries_resolve_to_original_receipts(self):
        original = read_json(T40)["explicit_carries"]
        self.assertEqual({6, 20, 25, 33, 47}, {r[1] for r in self.data["historical_pairs"]})
        self.assertEqual(5, len(self.data["historical_pairs"]))
        for alias, index, task, carry, receivers in self.data["historical_pairs"]:
            with self.subTest(alias=alias):
                actual = original[index - 1]
                self.assertEqual((task, carry, receivers),
                                 (actual["origin_task"], actual["id"], actual["receiving_rows"]))
                self.assertEqual("T40/EXISTING-" + str(index), self.items[alias][1])
                self.assertEqual("/".join(receivers).replace("/SP2-", "/"),
                                 self.items[self.items[alias][1]][1])
                record = actual["origin_record"]
                # Use the retained programme-relative evidence path, not the old host prefix.
                relative = record["path"].split("/3m/", 1)[1]
                self.assertEqual(record["sha256"], digest(ROOT / relative))

    def test_retained_artifact_identities_not_acceptance(self):
        original = read_json(T40)["explicit_carries"]
        self.assertEqual([6, 20, 33, 47], [r[0] for r in self.data["retained_artifacts"]])
        for index, path, sha in self.data["retained_artifacts"]:
            with self.subTest(index=index):
                record = original[index - 1]["origin_record"]
                receipt = ROOT / record["path"].split("/3m/", 1)[1]
                self.assertIn(sha, receipt.read_text())
                self.assertEqual(sha, digest(ROOT / path))
                self.assertEqual("REVIEW", self.items[f"T40/EXISTING-{index}"][0])

    def test_literal_values_and_cross_references(self):
        self.assertTrue(validate(ROOT, self.scope))
        literal = {r["ordinal"]: r for r in self.scope["audit10"]
                   if r["disposition"].startswith("literal-")}
        self.assertEqual(13, len(literal))
        self.assertEqual(13, len(self.data["literal_timing"]))
        self.assertEqual(set(literal), {r[0] for r in self.data["literal_timing"]})
        self.assertEqual(77, len(self.scope["audit10"]) - len(literal))
        self.assertTrue(all(not r["direct_first_consumer_credit"] for r in self.scope["audit10"]))
        expected_classes = {
            18: "runtime-restart", 19: "family-freeze",
            25: "criteria-approval", 31: "profile-freeze",
            32: "profile-qualification", 33: "profile-qualification",
            34: "consumer-entry", 35: "consumer-entry",
            39: "substantive-not-timing", 44: "selection-prerequisite",
            45: "selection-prerequisite", 62: "candidate-qualification",
            63: "candidate-qualification",
        }
        lines = ARCH.read_text().splitlines()
        for ordinal, binding, line, anchor, classification in self.data["literal_timing"]:
            with self.subTest(ordinal=ordinal):
                entry = literal[ordinal]
                self.assertEqual(binding, entry["binding"])
                lo, hi = entry["governing_arch_lines"]
                self.assertLessEqual(lo, line)
                self.assertLessEqual(line, hi)
                self.assertIn(anchor, lines[line - 1])
                self.assertEqual(expected_classes[ordinal], classification)
        self.assertEqual("substantive-not-timing", next(r[4] for r in self.data["literal_timing"] if r[0] == 39))
        self.assertFalse(self.scope["cn3"]["actual_closure_admitted"])

if __name__ == "__main__":
    unittest.main()
