"""Pure synthetic ordinary receipt comparator checks."""

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import ordinary_equivalence_receipt as eq


PACKAGE = "example.test/paint"
TEST = "TestPaint/blue"


class OrdinaryEquivalenceReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.cohort = {"id": "paint", "package": PACKAGE, "tests": [TEST],
                       "candidate": self.subject("a"), "reference": self.subject("b"),
                       "third": None}
        self.manifest = {"schema": "ordinary-equivalence-receipt-v1",
                         "cohorts": [self.cohort]}

    def artifact(self, name, raw):
        (self.base / name).write_bytes(raw)
        return {"file": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def subject(self, rev):
        modes = {}
        for mode in eq.MODES:
            stem = rev + "-" + mode
            records = [{"Package": PACKAGE, "Action": action,
                        **({"Test": test} if test else {})}
                       for action, test in (("start", None), ("run", "TestPaint"),
                                            ("run", TEST), ("pass", TEST),
                                            ("pass", "TestPaint"), ("pass", None))]
            events = ("\n".join(json.dumps(x) for x in records) + "\n").encode()
            profile = f"mode: atomic\n{PACKAGE}/paint.go:1.1,2.1 1 1\n".encode()
            modes[mode] = {"exit": 0, "events": self.artifact(stem + ".jsonl", events),
                           "profile": self.artifact(stem + ".cover", profile),
                           "output": self.artifact(stem + ".txt", b"blue\n")}
        return {"revision": rev * 40, "locks": {"go.mod": rev * 64, "go.sum": "f" * 64},
                "sources": {"paint.go": "c" * 64, "paint_test.go": "d" * 64},
                "modes": modes}

    def report(self):
        return eq.verify(self.manifest, self.base)["cohorts"][0]

    def test_two_modes_match_and_third_is_missing(self):
        result = self.report()
        for mode in eq.MODES:
            self.assertEqual(result["candidate_reference"][mode], {
                "status": "measured", "exit_equal": True, "named_pass": True,
                "output_equal": True})
            self.assertEqual(result["candidate_third"][mode], {
                "status": "not_supplied", "exit_equal": None, "named_pass": None,
                "output_equal": None})
        self.assertIsNone(result["subjects"]["third"])
        self.assertNotEqual(result["subjects"]["candidate"]["locks"],
                            result["subjects"]["reference"]["locks"])

    def test_actual_third_can_reuse_revision_but_not_artifacts(self):
        third = self.subject("c")
        third["revision"] = self.cohort["candidate"]["revision"]
        third["modes"]["race"] = None
        self.cohort["third"] = third
        result = self.report()
        self.assertTrue(result["candidate_third"]["normal"]["output_equal"])
        self.assertTrue(result["reference_third"]["normal"]["named_pass"])
        self.assertIsNone(result["candidate_third"]["race"]["named_pass"])
        third["modes"]["normal"]["events"] = self.cohort["candidate"]["modes"]["normal"]["events"]
        with self.assertRaises(ValueError):
            self.report()

    def test_output_difference_and_absence_do_not_become_equal(self):
        self.cohort["reference"]["modes"]["normal"]["output"] = self.artifact(
            "different.txt", b"green\n")
        self.cohort["reference"]["modes"]["race"]["output"] = None
        result = self.report()["candidate_reference"]
        self.assertFalse(result["normal"]["output_equal"])
        self.assertTrue(result["normal"]["named_pass"])
        self.assertIsNone(result["race"]["output_equal"])

    def test_exit_failure_is_distinct_from_missing(self):
        leg = self.cohort["reference"]["modes"]["normal"]
        leg.update(exit=1, profile=None)
        self.cohort["reference"]["modes"]["race"] = None
        result = self.report()["candidate_reference"]
        self.assertEqual(result["normal"], {"status": "nonpassing", "exit_equal": False,
                                           "named_pass": False, "output_equal": None})
        self.assertEqual(result["race"]["status"], "not_supplied")
        self.assertIsNone(result["race"]["exit_equal"])

    def test_invalid_inputs_never_produce_a_result(self):
        for change in ("empty", "duplicate", "source", "third_source", "digest",
                       "missing_profile", "wrong_events", "bool_exit", "same_revision"):
            with self.subTest(change=change):
                manifest = copy.deepcopy(self.manifest)
                item = manifest["cohorts"][0]
                leg = item["reference"]["modes"]["normal"]
                if change == "empty":
                    manifest["cohorts"] = []
                elif change == "duplicate":
                    manifest["cohorts"].append(copy.deepcopy(item))
                elif change == "source":
                    item["reference"]["sources"]["paint.go"] = "e" * 64
                elif change == "third_source":
                    item["third"] = self.subject("c")
                    item["third"]["sources"]["paint.go"] = "e" * 64
                elif change == "digest":
                    leg["events"]["sha256"] = "0" * 64
                elif change == "missing_profile":
                    leg["profile"] = None
                elif change == "wrong_events":
                    leg["events"] = self.artifact("wrong.jsonl", b"{}\n")
                elif change == "bool_exit":
                    leg["exit"] = False
                elif change == "same_revision":
                    item["reference"]["revision"] = item["candidate"]["revision"]
                with self.assertRaises(ValueError):
                    eq.verify(manifest, self.base)

    def test_multiple_cohorts_are_kept_separate(self):
        second = {"id": "another", "package": PACKAGE, "tests": [TEST],
                  "candidate": self.subject("c"), "reference": self.subject("d"),
                  "third": None}
        self.manifest["cohorts"].append(second)
        result = eq.verify(self.manifest, self.base)["cohorts"]
        self.assertEqual([x["id"] for x in result], ["paint", "another"])

    def structured(self):
        self.manifest["schema"] = eq.STRUCTURED
        self.cohort["operations"] = ["issue-A", "issue-C"]
        def step(name):
            return {"id": name, **{f: hashlib.sha256(f.encode()).hexdigest()
                                    for f in eq.OBSERVATION_FIELDS}, "witness": "e" * 64}
        return {"schema": "ordinary-observation-v1", "supplier": "test_scoped",
                "prestate_sha256": "a" * 64,
                "steps": [step("issue-A"), step("issue-C")]}

    def put_observation(self, side, mode, observation):
        self.cohort[side]["modes"][mode]["output"] = self.artifact(
            side + "-" + mode + "-observation.json", json.dumps(observation).encode())

    def structured_pair(self, mode="normal"):
        return self.report()["candidate_reference"][mode]["ordinary_observation"]

    def test_structured_test_supplier_all_normative_fields_and_witness(self):
        baseline = self.structured()
        # Synthetic observations exercise only the interface. No protocol values
        # or installed release qualification are implied.
        for mode in eq.MODES:
            self.put_observation("candidate", mode, baseline)
            self.put_observation("reference", mode, baseline)
        for mode in eq.MODES:
            result = self.structured_pair(mode)
            self.assertTrue(result["normative_equal"])
            self.assertEqual(["test_scoped", "test_scoped"], result["declared_suppliers"])
            self.assertTrue(result["prestate_equal"])
            self.assertTrue(result["sequence_equal"])
            self.assertEqual(["issue-A", "issue-C"], [s["id"] for s in result["steps"]])
            for step in result["steps"]:
                self.assertEqual(set(eq.OBSERVATION_FIELDS), set(step["fields"]))
                self.assertTrue(all(step["fields"].values()))
                self.assertTrue(step["witness_equal"])

        changed = copy.deepcopy(baseline)
        changed["steps"][0]["witness"] = "f" * 64
        changed["steps"][1]["witness"] = None
        self.put_observation("reference", "normal", changed)
        result = self.structured_pair()
        self.assertTrue(result["normative_equal"])
        self.assertFalse(result["steps"][0]["witness_equal"])
        self.assertIsNone(result["steps"][1]["witness_equal"])

    def test_structured_each_normative_dimension_is_required(self):
        baseline = self.structured()
        for mode in eq.MODES:
            for side in ("candidate", "reference"):
                self.put_observation(side, mode, baseline)
        for field in eq.OBSERVATION_FIELDS:
            with self.subTest(field=field):
                changed = copy.deepcopy(baseline)
                changed["steps"][1][field] = "0" * 64
                self.put_observation("reference", "normal", changed)
                result = self.structured_pair()
                self.assertFalse(result["normative_equal"])
                self.assertFalse(result["steps"][1]["fields"][field])
                self.assertTrue(all(result["steps"][0]["fields"].values()))
        for change in ("prestate", "order", "missing_step"):
            with self.subTest(change=change):
                changed = copy.deepcopy(baseline)
                if change == "prestate":
                    changed["prestate_sha256"] = "b" * 64
                elif change == "order":
                    changed["steps"].reverse()
                else:
                    changed["steps"].pop()
                self.put_observation("reference", "normal", changed)
                result = self.structured_pair()
                self.assertFalse(result["normative_equal"])
                self.assertEqual(change != "prestate", result["prestate_equal"])
                self.assertEqual(change == "prestate", result["sequence_equal"])

    def test_structured_identical_incomplete_steps_do_not_satisfy_roster(self):
        baseline = self.structured()
        partial = copy.deepcopy(baseline)
        partial["steps"].pop()
        for mode in eq.MODES:
            for side in ("candidate", "reference"):
                self.put_observation(side, mode, partial)
        result = self.structured_pair()
        self.assertTrue(result["sequence_equal"])
        self.assertFalse(result["expected_sequence_equal"])
        self.assertFalse(result["normative_equal"])
        for roster in ([], ["issue-A", "issue-A"], ["issue-A", 2], [""]):
            self.cohort["operations"] = roster
            with self.assertRaises(ValueError):
                self.report()

    def test_structured_missing_or_nonpassing_leg_not_qualified(self):
        baseline = self.structured()
        for mode in eq.MODES:
            for side in ("candidate", "reference"):
                self.put_observation(side, mode, baseline)
        self.cohort["reference"]["modes"]["normal"]["output"] = None
        self.assertIsNone(self.structured_pair())
        self.put_observation("reference", "normal", baseline)
        self.cohort["reference"]["modes"]["normal"].update(exit=1, profile=None)
        self.assertIsNone(self.structured_pair())
        self.cohort["reference"]["modes"]["normal"] = None
        self.assertIsNone(self.structured_pair())

    def test_ordinary_restart_role_cohorts_remain_independent(self):
        # Test-scoped receipt fixtures; no installed role, restart or canonical
        # network evidence is asserted by these synthetic observations.
        self.manifest["schema"] = eq.STRUCTURED
        validator = self.cohort
        validator["id"] = "ordinary-validator"
        observer = {"id": "ordinary-observer", "package": PACKAGE, "tests": [TEST],
                    "candidate": self.subject("c"), "reference": self.subject("d"),
                    "third": None}
        self.manifest["cohorts"].append(observer)
        phases = ["before-restart", "after-reopen", "after-restart-readback"]

        def digest(label):
            return hashlib.sha256(label.encode()).hexdigest()

        def observation(role):
            return {"schema": "ordinary-observation-v1", "supplier": "test_scoped",
                    "prestate_sha256": digest(role + "/prestate"),
                    "steps": [{"id": phase, **{field: digest(role + "/" + phase + "/" + field)
                                               for field in eq.OBSERVATION_FIELDS},
                               "witness": None} for phase in phases]}

        def put(cohort, side, mode, value):
            cohort[side]["modes"][mode]["output"] = self.artifact(
                cohort["id"] + "-" + side + "-" + mode + ".json",
                json.dumps(value).encode())

        for cohort in (validator, observer):
            cohort["operations"] = phases
            for mode in eq.MODES:
                for side in ("candidate", "reference"):
                    put(cohort, side, mode, observation(cohort["id"]))

        def results():
            return {row["id"]: row["candidate_reference"]
                    for row in eq.verify(self.manifest, self.base)["cohorts"]}

        for row in results().values():
            for mode in eq.MODES:
                self.assertTrue(row[mode]["ordinary_observation"]["normative_equal"])

        # Agreement on only pre-restart observations must not count as a
        # completed restart pair for the observer, or affect the validator.
        partial = observation(observer["id"])
        partial["steps"].pop()
        for side in ("candidate", "reference"):
            put(observer, side, "normal", partial)
        result = results()
        self.assertTrue(result[validator["id"]]["normal"]["ordinary_observation"]["normative_equal"])
        incomplete = result[observer["id"]]["normal"]["ordinary_observation"]
        self.assertTrue(incomplete["sequence_equal"])
        self.assertFalse(incomplete["expected_sequence_equal"])
        self.assertFalse(incomplete["normative_equal"])
        self.assertTrue(result[observer["id"]]["race"]["ordinary_observation"]["normative_equal"])

        # Restore the full declared observation pair and then distinguish
        # post-reopen ordinary state from before-restart evidence.
        complete = observation(observer["id"])
        put(observer, "candidate", "normal", complete)
        changed = copy.deepcopy(complete)
        changed["steps"][1]["ordinary_state"] = digest("different after reopen")
        put(observer, "reference", "normal", changed)
        compared = results()[observer["id"]]["normal"]["ordinary_observation"]
        self.assertTrue(compared["expected_sequence_equal"])
        self.assertTrue(all(compared["steps"][0]["fields"].values()))
        self.assertFalse(compared["steps"][1]["fields"]["ordinary_state"])
        self.assertFalse(compared["normative_equal"])

    def test_structured_declared_third_scope_is_separate(self):
        baseline = self.structured()
        self.cohort["third"] = self.subject("c")
        actual = copy.deepcopy(baseline)
        actual["supplier"] = "installed"
        for mode in eq.MODES:
            for side in ("candidate", "reference"):
                self.put_observation(side, mode, baseline)
            self.put_observation("third", mode, actual)
        result = self.report()
        for name in ("candidate_third", "reference_third"):
            for mode in eq.MODES:
                comparison = result[name][mode]
                self.assertFalse(comparison["output_equal"])  # scope metadata differs
                structured = comparison["ordinary_observation"]
                self.assertTrue(structured["normative_equal"])
                self.assertEqual(["test_scoped", "installed"], structured["declared_suppliers"])

    def test_structured_invalid_observation_is_rejected(self):
        baseline = self.structured()
        for mode in eq.MODES:
            for side in ("candidate", "reference"):
                self.put_observation(side, mode, baseline)
        for change in ("schema", "scope", "prestate", "empty", "duplicate",
                       "id", "missing", "digest", "witness", "extra"):
            with self.subTest(change=change):
                item = copy.deepcopy(baseline)
                if change == "schema":
                    item["schema"] = "unknown"
                elif change == "scope":
                    item["supplier"] = "unknown"
                elif change == "prestate":
                    item["prestate_sha256"] = "absent"
                elif change == "empty":
                    item["steps"] = []
                elif change == "duplicate":
                    item["steps"].append(item["steps"][0])
                elif change == "id":
                    item["steps"][0]["id"] = ""
                elif change == "missing":
                    del item["steps"][0]["gas"]
                elif change == "digest":
                    item["steps"][0]["result"] = "absent"
                elif change == "witness":
                    item["steps"][0]["witness"] = 1
                else:
                    item["steps"][0]["extra"] = "unexpected"
                self.put_observation("reference", "normal", item)
                with self.assertRaises(ValueError):
                    self.report()

    def test_cli_hashes_manifest_and_rejects_duplicate_members(self):
        path = self.base / "manifest.json"
        raw = json.dumps(self.manifest).encode()
        path.write_bytes(raw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            eq.main(["--manifest", str(path)])
        self.assertEqual(json.loads(output.getvalue())["manifest_sha256"],
                         hashlib.sha256(raw).hexdigest())
        self.assertNotIn(str(self.base), output.getvalue())
        path.write_text('{"schema":"first","schema":"second","cohorts":[]}')
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                eq.main(["--manifest", str(path)])
        self.assertEqual(error.exception.code, 1)
        self.assertEqual(out.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
