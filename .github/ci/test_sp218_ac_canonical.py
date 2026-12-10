"""SP2-18 Part A 6178-6183: offline A/C canonical pair qualification.

The installed observations must be supplied by the admitted SP2-13 producer.
No B registration, signing, submission, startup or authority is exercised here.
The command-line entry point replays the existing signed deploy verifier.
The unittest fixtures below test the consumer contract only.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ordinary_equivalence_receipt import OBSERVATION_FIELDS, compare_observations, observation, unique_object

UPSTREAM = "5123176d1fa9237e52df2680d4e8bbcdc3ceb11a"
UPSTREAM_TREE = "d25f0246d6904754fee4b9270c7baec495366a2d"
# R38's signed accepted-held deploy module 4dbbe951ec, not a new supplier.
VERIFIER_SHA256 = "562d38382fac545dd5224386314f654e667753ab6cf509ff2bf4518464ff9d11"
# Exact A/C segments of sp218_observations.py:segments (4dbbe951ec).
OPERATIONS = {
    "ac-supply": ("A", "C", "A.roles", "A.mint", "A.burn", "C.roles", "C.mint", "C.burn"),
    "ac-pause": ("A", "C", "A.pause", "A.unpause", "C.pause", "C.unpause"),
    "ac-roles": ("A", "C", "A.roles_other", "A.roles_remove", "C.roles_other", "C.roles_remove"),
    "ac-control": ("A", "C", "A.control.transfer", "A.freeze", "A.unfreeze",
                   "C.control.transfer", "C.freeze", "C.unfreeze", "ordinary.multi"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_object(raw):
    value = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(value, dict), "expected_object")
    return value


def read_manifest(directory):
    return (directory / "manifest.json").read_bytes()


def read_issuer(raw, expected):
    rows = [read_object(line) for line in raw.splitlines()]
    observed = [row for row in rows if row["kind"] == "sp218-observation"]
    require(tuple(row["id"] for row in observed) == expected, "ac_operation_roster_differs")
    issuers = []
    for entry in observed[:2]:
        row = entry["row"]
        request, history = row["request"], row["history"]
        require(isinstance(request["sender"], str) and bool(request["sender"])
                and request["sender"] == history["sender"], "ac_issuer_not_observed")
        issuers.append(request["sender"])
    require(issuers[0] == issuers[1], "ac_different_issuer")
    return issuers[0]


def check_segment(segment, candidate_commit, reference, candidate,
                  reference_admit, candidate_admit, work, node, proxy, verify_pair):
    require(segment in OPERATIONS, "not_ac_segment")
    require(re.fullmatch(r"[0-9a-f]{40}", candidate_commit) is not None
            and candidate_commit != UPSTREAM, "exact_candidate_required")
    reference_raw, candidate_raw = read_manifest(reference), read_manifest(candidate)
    r, c = read_object(reference_raw), read_object(candidate_raw)
    require(r["schema"] == "sp218-upstream-reference-v1"
            and r["node"] == {"commit": UPSTREAM, "tree": UPSTREAM_TREE},
            "pinned_upstream_required")
    require(c["schema"] == "f3-sealed-localnet-manifest-v1"
            and c["node"]["commit"] == candidate_commit, "candidate_commit_differs")
    require(r["sp218_observation_segment"] == c["sp218_observation_segment"] == segment,
            "ac_segment_differs")
    require(r["candidate_manifest_sha256"] == digest(candidate_raw),
            "candidate_manifest_differs")
    receipt_path = work / "PAIR.json"
    receipt_raw = receipt_path.read_bytes()
    require(read_object(receipt_raw) == {"status": "PASS", "reference": digest(reference_raw),
                                       "candidate": digest(candidate_raw), "segment": segment},
            "actual_pair_receipt_missing_or_differs")
    reference_path = work / "reference/sp218/OBSERVATIONS.jsonl"
    candidate_path = work / "candidate/out/sp218/OBSERVATIONS.jsonl"
    reference_obs, candidate_obs = reference_path.read_bytes(), candidate_path.read_bytes()
    expected = OPERATIONS[segment]
    require(read_issuer(reference_obs, expected) == read_issuer(candidate_obs, expected),
            "paired_issuer_differs")
    # The actual R38 verifier independently validates admission, package and
    # runtime identities and canonical read windows; then compares complete
    # ordinary return/code/gas/state/results/commitments/events projections.
    require(verify_pair(reference, candidate, reference_admit, candidate_admit,
                        node, proxy, work) is True, "canonical_pair_not_equal")
    require((read_manifest(reference), read_manifest(candidate), receipt_path.read_bytes(),
             reference_path.read_bytes(), candidate_path.read_bytes()) ==
            (reference_raw, candidate_raw, receipt_raw, reference_obs, candidate_obs),
            "pair_inputs_changed_during_verification")


def check_package(pairs, candidate_commit, node, proxy, verify_pair):
    require(set(pairs) == set(OPERATIONS), "incomplete_ac_segment_roster")
    for name in OPERATIONS:
        check_segment(name, candidate_commit, *pairs[name], node, proxy, verify_pair)


def load_verifier(path):
    raw = path.read_bytes()
    require(digest(raw) == VERIFIER_SHA256, "unreviewed_verifier_bytes")
    spec = importlib.util.spec_from_file_location("sp218_approved_reference", path)
    module = importlib.util.module_from_spec(spec)
    # Execute the exact checked bytes, not a later file reread or cached bytecode.
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.verify_pair


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--verifier", required=True, type=Path)
    parser.add_argument("--upstream-node", required=True, type=Path)
    parser.add_argument("--proxy", required=True, type=Path)
    parser.add_argument("--pair", nargs=6, action="append", required=True,
                        metavar=("SEGMENT", "REFERENCE", "CANDIDATE", "REFERENCE_ADMIT",
                                 "CANDIDATE_ADMIT", "WORK"))
    args = parser.parse_args()
    try:
        pairs = {}
        for name, *paths in args.pair:
            require(name not in pairs, "duplicate_ac_segment")
            pairs[name] = tuple(Path(p).resolve(strict=True) for p in paths)
        check_package(pairs, args.candidate_commit, args.upstream_node.resolve(strict=True),
                      args.proxy.resolve(strict=True), load_verifier(args.verifier.resolve(strict=True)))
    except (ValueError, OSError, KeyError, TypeError, IndexError) as error:
        # Fail closed; never echo receipt paths or contents.
        parser.exit(1, "SP2-18 A/C canonical pair unavailable or different\n")
    print("SP2-18 A/C canonical pair PASS (4 segments, 29 ordinary operations; B excluded)")


class CanonicalACComparatorTest(unittest.TestCase):
    """Explicit test-scoped DTOs: never installed observations or admission."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.candidate = "a" * 40
        self.node, self.proxy = self.root / "upstream", self.root / "proxy"
        self.pairs = {name: self.fixture(name) for name in OPERATIONS}
        self.verify_pair = Mock(return_value=True)

    @staticmethod
    def encode(value):
        return json.dumps(value, sort_keys=True).encode()

    @staticmethod
    def transcript(ids, issuer="test-scoped-issuer"):
        return b"\n".join(json.dumps({"kind": "sp218-observation", "id": name,
                                     "row": {"request": {"sender": issuer},
                                             "history": {"sender": issuer}}}).encode()
                          for name in ids) + b"\n"

    def fixture(self, name):
        base = self.root / name
        reference, candidate, work = (base / part for part in ("ref", "candidate", "work"))
        rp = work / "reference/sp218/OBSERVATIONS.jsonl"
        cp = work / "candidate/out/sp218/OBSERVATIONS.jsonl"
        for directory in (reference, candidate, rp.parent, cp.parent):
            directory.mkdir(parents=True)
        cm = self.encode({"schema": "f3-sealed-localnet-manifest-v1",
                          "node": {"commit": self.candidate}, "sp218_observation_segment": name})
        rm = self.encode({"schema": "sp218-upstream-reference-v1",
                          "node": {"commit": UPSTREAM, "tree": UPSTREAM_TREE},
                          "sp218_observation_segment": name, "candidate_manifest_sha256": digest(cm)})
        (reference / "manifest.json").write_bytes(rm)
        (candidate / "manifest.json").write_bytes(cm)
        (work / "PAIR.json").write_bytes(self.encode({"status": "PASS", "reference": digest(rm),
                                                     "candidate": digest(cm), "segment": name}))
        rp.write_bytes(self.transcript(OPERATIONS[name]))
        cp.write_bytes(self.transcript(OPERATIONS[name]))
        return reference, candidate, reference / "ADMIT.txt", candidate / "ADMIT.txt", work

    def verify(self, pairs=None, candidate=None):
        check_package(self.pairs if pairs is None else pairs, candidate or self.candidate,
                      self.node, self.proxy, self.verify_pair)

    def test_exact_ac_roster_calls_offline_comparator_for_each_pair(self):
        self.verify()
        self.assertEqual(sum(len(x) for x in OPERATIONS.values()), 29)
        self.assertEqual(self.verify_pair.call_count, 4)
        for call, pair in zip(self.verify_pair.call_args_list, self.pairs.values()):
            reference, candidate, ra, ca, work = pair
            self.assertEqual(call.args, (reference, candidate, ra, ca, self.node, self.proxy, work))

    def test_missing_or_extra_segment_never_gets_credit(self):
        for invalid in ({k: v for k, v in self.pairs.items() if k != "ac-control"},
                        {**self.pairs, "B": self.pairs["ac-supply"]}):
            with self.assertRaisesRegex(ValueError, "incomplete_ac_segment_roster"):
                self.verify(invalid)
            self.verify_pair.assert_not_called()

    def test_stale_reference_candidate_or_pair_receipt_refused(self):
        reference, candidate, _, _, work = self.pairs["ac-supply"]
        for path, field, value in (
            (reference / "manifest.json", "node", {"commit": "b" * 40, "tree": UPSTREAM_TREE}),
            (candidate / "manifest.json", "node", {"commit": "b" * 40}),
            (reference / "manifest.json", "candidate_manifest_sha256", "0" * 64),
            (work / "PAIR.json", "status", "FAIL"),
        ):
            original = path.read_bytes()
            wrong = read_object(original)
            wrong[field] = value
            path.write_bytes(self.encode(wrong))
            with self.assertRaises(ValueError):
                self.verify()
            self.verify_pair.assert_not_called()
            path.write_bytes(original)
        (work / "PAIR.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        self.verify_pair.assert_not_called()

    def test_missing_reordered_or_regulated_operation_refused(self):
        for side in ("reference/sp218", "candidate/out/sp218"):
            work = self.pairs["ac-supply"][-1]
            path = work / side / "OBSERVATIONS.jsonl"
            original = path.read_bytes()
            ids = OPERATIONS["ac-supply"]
            for wrong in (ids[:-1], ("C", "A", *ids[2:]), ("A", "B", "C", *ids[2:]),
                          (*ids, "A.burn")):
                path.write_bytes(self.transcript(wrong))
                with self.assertRaisesRegex(ValueError, "ac_operation_roster_differs"):
                    self.verify()
                self.verify_pair.assert_not_called()
            path.write_bytes(original)

    def test_same_issuer_required_within_and_across_pair(self):
        work = self.pairs["ac-supply"][-1]
        path = work / "candidate/out/sp218/OBSERVATIONS.jsonl"
        original = path.read_bytes()
        rows = [read_object(line) for line in original.splitlines()]
        rows[1]["row"]["request"]["sender"] = rows[1]["row"]["history"]["sender"] = "other"
        path.write_bytes(b"\n".join(self.encode(x) for x in rows))
        with self.assertRaisesRegex(ValueError, "ac_different_issuer"):
            self.verify()
        self.verify_pair.assert_not_called()
        path.write_bytes(self.transcript(OPERATIONS["ac-supply"], "other"))
        with self.assertRaisesRegex(ValueError, "paired_issuer_differs"):
            self.verify()
        self.verify_pair.assert_not_called()

    def test_offline_comparator_failure_cannot_be_relabelled_pass(self):
        self.verify_pair.return_value = False
        with self.assertRaisesRegex(ValueError, "canonical_pair_not_equal"):
            self.verify()
        self.verify_pair.assert_called_once()
        self.verify_pair.side_effect = ValueError("ordinary gas/readback differs")
        with self.assertRaisesRegex(ValueError, "ordinary gas/readback differs"):
            self.verify()

    def test_pair_evidence_change_during_comparison_refused(self):
        path = self.pairs["ac-supply"][-1] / "PAIR.json"
        def changed(*args):
            path.write_bytes(path.read_bytes() + b" ")
            return True
        self.verify_pair.side_effect = changed
        with self.assertRaisesRegex(ValueError, "pair_inputs_changed_during_verification"):
            self.verify()

    def test_all_29_ac_observation_fields_equal_or_refused(self):
        # The existing independent Node receipt comparator is exercised for
        # every A/C operation and every Part A 6184-6194 equality dimension.
        # These are labelled test-scoped values, not measured canonical bytes.
        for segment, ids in OPERATIONS.items():
            baseline = {"schema": "ordinary-observation-v1", "supplier": "test_scoped",
                        "prestate_sha256": digest(b"test-scoped matched prestate"),
                        "steps": [{"id": name,
                                   **{field: digest((segment + "/" + name + "/" + field).encode())
                                      for field in OBSERVATION_FIELDS},
                                   "witness": None} for name in ids]}
            def leg(record):
                return {"exit": 0, "observation": observation(self.encode(record))}
            expected = list(ids)
            result = compare_observations(leg(baseline), leg(baseline), expected)
            self.assertTrue(result["normative_equal"])
            self.assertEqual(result["declared_suppliers"], ["test_scoped", "test_scoped"])
            self.assertEqual([step["id"] for step in result["steps"]], expected)
            self.assertTrue(all(all(step["fields"].values()) for step in result["steps"]))
            for index, name in enumerate(ids):
                for field in OBSERVATION_FIELDS:
                    with self.subTest(segment=segment, operation=name, field=field):
                        changed = copy.deepcopy(baseline)
                        changed["steps"][index][field] = digest(b"test-scoped changed field")
                        result = compare_observations(leg(baseline), leg(changed), expected)
                        self.assertFalse(result["normative_equal"])
                        self.assertFalse(result["steps"][index]["fields"][field])
                        self.assertEqual(sum(not passed for step in result["steps"]
                                             for passed in step["fields"].values()), 1)
            changed = copy.deepcopy(baseline)
            changed["prestate_sha256"] = digest(b"other test-scoped prestate")
            self.assertFalse(compare_observations(leg(baseline), leg(changed), expected)["normative_equal"])
            changed = copy.deepcopy(baseline)
            changed["steps"].pop()
            self.assertFalse(compare_observations(leg(changed), leg(changed), expected)["normative_equal"])
            self.assertIsNone(compare_observations(leg(baseline), None, expected))

    def test_verifier_executes_exact_checked_bytes(self):
        file = self.root / "reviewed.py"
        checked = b"def verify_pair(): return 'checked test fixture'\n"
        file.write_bytes(b"def verify_pair(): return 'other test fixture'\n")
        with patch(__name__ + ".VERIFIER_SHA256", digest(checked)), \
             patch.object(Path, "read_bytes", return_value=checked):
            verify = load_verifier(file)
        self.assertEqual(verify(), "checked test fixture")

    def test_read_only_verifier_rejects_unreviewed_code(self):
        file = self.root / "unreviewed.py"
        file.write_text("# test-scoped unexpected bytes; do not execute\n")
        with self.assertRaisesRegex(ValueError, "unreviewed_verifier_bytes"):
            load_verifier(file)


if __name__ == "__main__":
    main()
