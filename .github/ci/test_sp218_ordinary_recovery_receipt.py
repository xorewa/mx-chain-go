"""SP2-18 package 18.7: paired, detached ordinary recovery observations."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import ordinary_equivalence_receipt as eq
from ordinary_observation_capture import capture


ROUTES = ("same-shard", "cross-shard", "relayed")
PHASES = ("before-restart", "restart-retained", "restart-new",
          "before-reassignment", "reassignment-retained", "reassignment-new")
SIDES = ("candidate", "reference")
PACKAGE = "example.test/ordinary-recovery"
TEST = "TestRecoveryObservation"


class OrdinaryRecoveryReceiptTests(unittest.TestCase):
    """Synthetic test suppliers only, not native routing or finality evidence."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.manifest = {"schema": eq.STRUCTURED, "cohorts": []}
        self.observations = {}
        self.serial = 0
        for route in ROUTES:
            item = {"id": route, "package": PACKAGE, "tests": [TEST],
                    "operations": self.operations(route), "third": None}
            for side, revision in zip(SIDES, ("a", "b")):
                item[side] = {
                    "revision": revision * 40,
                    "locks": {"go.mod": revision * 64, "go.sum": "f" * 64},
                    "sources": {"fixture_test.go": "c" * 64},
                    "modes": {}}
                for mode in eq.MODES:
                    records = [{"Package": PACKAGE, "Action": action,
                                **({"Test": TEST} if named else {})}
                               for action, named in (("start", False), ("run", True),
                                                     ("pass", True), ("pass", False))]
                    events = ("\n".join(map(json.dumps, records)) + "\n").encode()
                    profile = f"mode: atomic\n{PACKAGE}/fixture.go:1.1,2.1 1 1\n".encode()
                    value = self.build_observation(route, side, mode)
                    self.observations[route, side, mode] = value
                    item[side]["modes"][mode] = {
                        "exit": 0, "events": self.artifact(events),
                        "profile": self.artifact(profile),
                        "output": self.artifact(json.dumps(value).encode())}
            self.manifest["cohorts"].append(item)

    @staticmethod
    def operations(route):
        return [f"{route}/{phase}" for phase in PHASES]

    def artifact(self, raw):
        self.serial += 1
        name = f"artifact-{self.serial}"
        (self.base / name).write_bytes(raw)
        return {"file": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def build_observation(self, route, side, mode):
        # Each side has separately captured bytes. Normative bytes omit the
        # supplier identity; witness bytes distinguish the separate captures.
        roster = self.operations(route)
        steps = [{"id": step,
                  **{field: self.artifact(f"{step}/{field}".encode())
                     for field in eq.OBSERVATION_FIELDS},
                  "witness": self.artifact(f"{side}/{mode}/{step}".encode())}
                 for step in roster]
        return capture({"schema": "ordinary-capture-manifest-v1",
                        "supplier": "test_scoped",
                        "prestate": self.artifact(f"{route}/prestate".encode()),
                        "operations": roster, "steps": steps}, self.base)

    def result(self, manifest=None):
        data = self.manifest if manifest is None else manifest
        return {row["id"]: row for row in eq.verify(data, self.base)["cohorts"]}

    @staticmethod
    def leg(manifest, route, side, mode):
        return next(row for row in manifest["cohorts"] if row["id"] == route)[side]["modes"][mode]

    def put(self, manifest, route, side, mode, value):
        self.leg(manifest, route, side, mode)["output"] = self.artifact(
            json.dumps(value).encode())

    def assert_unaffected(self, results, affected_route, affected_mode):
        for route, row in results.items():
            for mode in eq.MODES:
                if (route, mode) != (affected_route, affected_mode):
                    self.assertTrue(row["candidate_reference"][mode][
                        "ordinary_observation"]["normative_equal"])

    def test_baseline_candidate_each_route_each_phase(self):
        for route, row in self.result().items():
            self.assertEqual(self.operations(route), row["operations"])
            for mode in eq.MODES:
                with self.subTest(route=route, mode=mode):
                    pair = row["candidate_reference"][mode]
                    self.assertTrue(pair["named_pass"])
                    observation = pair["ordinary_observation"]
                    self.assertEqual(["test_scoped", "test_scoped"],
                                     observation["declared_suppliers"])
                    self.assertTrue(observation["normative_equal"])
                    self.assertTrue(observation["prestate_equal"])
                    self.assertTrue(observation["expected_sequence_equal"])
                    self.assertEqual(self.operations(route),
                                     [step["id"] for step in observation["steps"]])
                    for step in observation["steps"]:
                        self.assertEqual({field: True for field in eq.OBSERVATION_FIELDS},
                                         step["fields"])
                        self.assertFalse(step["witness_equal"])
                    self.assertIsNone(row["candidate_third"][mode]["ordinary_observation"])
                    self.assertIsNone(row["reference_third"][mode]["ordinary_observation"])

    def test_distinct_recovery_observations_do_not_get_cross_credit(self):
        for route in ROUTES:
            for mode in eq.MODES:
                for index in (1, 2, 4, 5):
                    for field in eq.OBSERVATION_FIELDS:
                        with self.subTest(route=route, mode=mode, phase=PHASES[index], field=field):
                            manifest = copy.deepcopy(self.manifest)
                            value = copy.deepcopy(self.observations[route, "reference", mode])
                            value["steps"][index][field] = hashlib.sha256(
                                f"distinct/{route}/{PHASES[index]}/{field}".encode()).hexdigest()
                            self.put(manifest, route, "reference", mode, value)
                            result = self.result(manifest)
                            compared = result[route]["candidate_reference"][mode]["ordinary_observation"]
                            self.assertTrue(compared["expected_sequence_equal"])
                            self.assertFalse(compared["normative_equal"])
                            for n, step in enumerate(compared["steps"]):
                                self.assertEqual({f: (n, f) != (index, field)
                                                  for f in eq.OBSERVATION_FIELDS}, step["fields"])
                            self.assert_unaffected(result, route, mode)

    def test_unavailable_recovery_is_never_an_observed_match(self):
        for route in ROUTES:
            for side in SIDES:
                for mode in eq.MODES:
                    with self.subTest(route=route, side=side, mode=mode):
                        manifest = copy.deepcopy(self.manifest)
                        self.leg(manifest, route, side, mode)["output"] = None
                        result = self.result(manifest)
                        pair = result[route]["candidate_reference"][mode]
                        self.assertIsNone(pair["ordinary_observation"])
                        self.assertIsNone(pair["output_equal"])
                        self.assert_unaffected(result, route, mode)

    def test_matching_partial_recovery_does_not_satisfy_full_roster(self):
        for route in ROUTES:
            for mode in eq.MODES:
                for phase in PHASES:
                    with self.subTest(route=route, mode=mode, missing=phase):
                        manifest = copy.deepcopy(self.manifest)
                        for side in SIDES:
                            value = copy.deepcopy(self.observations[route, side, mode])
                            value["steps"].pop(PHASES.index(phase))
                            self.put(manifest, route, side, mode, value)
                        result = self.result(manifest)
                        compared = result[route]["candidate_reference"][mode]["ordinary_observation"]
                        self.assertTrue(compared["sequence_equal"])
                        self.assertFalse(compared["expected_sequence_equal"])
                        self.assertFalse(compared["normative_equal"])
                        self.assert_unaffected(result, route, mode)
