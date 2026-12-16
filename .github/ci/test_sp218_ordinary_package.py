"""SP2-18 whole-package verifier tests; all bytes are test-scoped fixtures.

SYNTHETIC — localnet only; does not satisfy any authentic-source requirement
(entry 296). The installed declarations in these tests exercise the parser;
they are not real installed observations or admission.
"""

import copy
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import ordinary_equivalence_receipt as equivalence
import sp218_ordinary_package as row


PACKAGE = "example.test/sp218-ordinary"
TEST = "TestOrdinaryPair"


class SP218OrdinaryPackageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.serial = 0
        self.candidate = {"commit": "a" * 40, "tree": "b" * 40,
                          "locks": {"go.mod": "c" * 64, "go.sum": "d" * 64},
                          "package": {"manifest_sha256": "3" * 64,
                                      "admission_sha256": "4" * 64,
                                      "runtime_sha256": "5" * 64}}
        self.reference = {"commit": row.REFERENCE_COMMIT, "tree": row.REFERENCE_TREE,
                          "locks": copy.deepcopy(row.REFERENCE_LOCKS),
                          "package": {"manifest_sha256": "6" * 64,
                                      "admission_sha256": "7" * 64,
                                      "runtime_sha256": "a" * 64}}
        self.runner = {"source": row.RUNNER_SOURCE,
                       "sha256": {"candidate": "2" * 64, "reference": "9" * 64},
                       "module": row.RUNNER_MODULE,
                       "module_sha256": {"candidate": "2" * 64,
                                         "reference": "9" * 64},
                       "runtime_sha256": {"candidate": "5" * 64,
                                          "reference": "a" * 64},
                       "entrypoint": row.RUNNER_ENTRYPOINT,
                       "entrypoint_sha256": "8" * 64}
        definitions = {
            "18.3": {name: list(operations) for name, operations in row.AC_OPERATIONS.items()},
            "18.4": {name: list(operations)
                     for name, operations in row.RESTART_OPERATIONS.items()},
            "18.5": {name: list(operations)
                     for name, operations in row.GUARDIAN_OPERATIONS.items()},
            "18.6": {name: list(operations)
                     for name, operations in row.FAMILY_OPERATIONS.items()},
            "18.7": {route: [f"{route}/{phase}" for phase in row.RECOVERY_PHASES]
                     for route in row.RECOVERY_ROUTES},
        }
        self.receipts = {}
        package_records = []
        corpus = []
        for package_id in row.PACKAGE_IDS:
            receipt = self.make_receipt(package_id, definitions[package_id])
            self.receipts[package_id] = receipt
            package_records.append({
                "id": package_id,
                "execution": {"package": PACKAGE, "tests": [TEST],
                              "sources": {"ordinary_fixture_test.go": "1" * 64},
                              "runner": copy.deepcopy(self.runner)},
                "receipt": self.reference_artifact(receipt)})
            for cohort, operations in definitions[package_id].items():
                reachability = f"tx_type_routes|route/{package_id}/{cohort}"
                outputs = {field: row.CLASSIFICATIONS[index % 2]
                           for index, field in enumerate(equivalence.OBSERVATION_FIELDS)}
                corpus.append({"id": f"{package_id}/{cohort}", "package": package_id,
                               "cohort": cohort, "operations": operations,
                               "reachability": {reachability: {
                                   "operations": [operations[0]], "outputs": outputs,
                                   "access_witness": cohort.startswith("ac-")}}})
        generated = [{"layer": "tx_type_routes", "key": name.split("|", 1)[1],
                      "class": "CLASSIFIED_DISPATCH", "basis": "test-scoped generated row",
                      "test": "example.test:TestOrdinaryPair"}
                     for route in corpus for name in route["reachability"]]
        generated.extend([
            {"layer": "system_sc_dispatch", "key": "protected/registration",
             "class": "PROTECTED_GUARD", "basis": "test-scoped generated row",
             "test": "example.test:TestProtected"},
            {"layer": "builtin_factory", "key": "read-only/unrelated",
             "class": "READ_ONLY", "basis": "test-scoped generated row",
             "test": "example.test:TestReadOnly"},
        ])
        present = {item["layer"] for item in generated}
        for layer in row.P17_LAYERS:
            if layer not in present:
                generated.append({"layer": layer, "key": "not-applicable/filler",
                                  "class": "READ_ONLY",
                                  "basis": "test-scoped generated layer row",
                                  "test": "example.test:TestReadOnly"})
        counts = {}
        for item in generated:
            counts.setdefault(item["layer"], {})
            counts[item["layer"]][item["class"]] = \
                counts[item["layer"]].get(item["class"], 0) + 1
        inventory = {"counts": counts, "rows": generated}
        dispositions = [{"id": item["layer"] + "|" + item["key"],
                         "disposition": ("ordinary" if item["key"].startswith("route/")
                                         else "excluded-protected"
                                         if item["class"] == "PROTECTED_GUARD"
                                         else "not-applicable"),
                         "basis": "test-scoped applicability review"}
                        for item in generated]
        self.inventory = self.base / "reachability.json"
        self.inventory.write_bytes(self.encode(inventory))
        applicability = {"schema": "sp218-ordinary-applicability-v1",
                         "inventory_sha256": hashlib.sha256(
                             self.inventory.read_bytes()).hexdigest(),
                         "sources": {source: "9" * 64 for source in row.P17_SOURCES},
                         "routes": dispositions}
        self.applicability = self.base / "applicability.json"
        self.applicability.write_bytes(self.encode(applicability))
        self.manifest = {"schema": row.SCHEMA, "candidate": self.candidate,
                         "reference": self.reference, "runner": self.runner,
                         "packages": package_records,
                         "corpus": {"id": "18.8",
                                    "inventory": self.reference_artifact(self.inventory),
                                    "applicability": self.reference_artifact(
                                        self.applicability),
                                    "routes": corpus}}

    def write(self, directory, raw, suffix="bin"):
        self.serial += 1
        path = directory / f"artifact-{self.serial}.{suffix}"
        path.write_bytes(raw)
        return {"file": path.name, "sha256": hashlib.sha256(raw).hexdigest()}

    @staticmethod
    def encode(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

    def events(self):
        records = [
            {"Package": PACKAGE, "Action": "start"},
            {"Package": PACKAGE, "Action": "run", "Test": TEST},
            {"Package": PACKAGE, "Action": "pass", "Test": TEST},
            {"Package": PACKAGE, "Action": "pass"},
        ]
        return ("\n".join(json.dumps(item) for item in records) + "\n").encode()

    def observation(self, cohort, operations, witness):
        def value(label):
            return hashlib.sha256(f"{cohort}/{label}".encode()).hexdigest()
        return {"schema": "ordinary-observation-v1", "supplier": "installed",
                "prestate_sha256": value("prestate"),
                "steps": [{"id": operation,
                           **{field: value(f"{operation}/{field}")
                              for field in equivalence.OBSERVATION_FIELDS},
                           "witness": (value(f"{witness}/{operation}")
                                       if cohort.startswith("ac-") else None)}
                          for operation in operations]}

    def make_receipt(self, package_id, definitions):
        directory = self.base / package_id
        directory.mkdir()
        manifest = {"schema": equivalence.STRUCTURED, "cohorts": []}
        for cohort, operations in definitions.items():
            item = {"id": cohort, "package": PACKAGE, "tests": [TEST],
                    "operations": operations, "third": None}
            for side, subject in (("candidate", self.candidate), ("reference", self.reference)):
                item[side] = {"revision": subject["commit"], "locks": subject["locks"],
                              "sources": {"ordinary_fixture_test.go": "1" * 64},
                              "modes": {}}
                for mode in equivalence.MODES:
                    observed = self.observation(cohort, operations, f"{side}/{mode}")
                    item[side]["modes"][mode] = {
                        "exit": 0, "events": self.write(directory, self.events(), "jsonl"),
                        "profile": self.write(directory,
                                              f"mode: atomic\n{PACKAGE}/fixture.go:1.1,2.1 1 1\n".encode(),
                                              "cover"),
                        "output": self.write(directory, self.encode(observed), "json"),
                    }
            manifest["cohorts"].append(item)
        receipt = directory / "receipt.json"
        receipt.write_bytes(self.encode(manifest))
        return receipt

    def reference_artifact(self, path):
        raw = path.read_bytes()
        return {"file": str(path.relative_to(self.base)),
                "sha256": hashlib.sha256(raw).hexdigest()}

    def result(self, manifest=None):
        return row.verify(self.manifest if manifest is None else manifest, self.base)

    def rewrite_receipt(self, package_id, manifest):
        path = self.receipts[package_id]
        path.write_bytes(self.encode(manifest))
        record = next(item for item in self.manifest["packages"] if item["id"] == package_id)
        record["receipt"] = self.reference_artifact(path)

    def load_receipt(self, package_id):
        return json.loads(self.receipts[package_id].read_bytes())

    def rewrite_inventory(self, inventory):
        self.inventory.write_bytes(self.encode(inventory))
        self.manifest["corpus"]["inventory"] = self.reference_artifact(self.inventory)

    def rewrite_applicability(self, applicability):
        self.applicability.write_bytes(self.encode(applicability))
        self.manifest["corpus"]["applicability"] = self.reference_artifact(
            self.applicability)

    def test_complete_18_3_through_18_8_package_passes(self):
        result = self.result()
        self.assertEqual("PASS", result["status"])
        self.assertEqual(self.candidate["commit"], result["candidate"]["commit"])
        self.assertEqual(self.runner["runtime_sha256"], result["runner"]["runtime_sha256"])
        self.assertEqual({"18.3": 4, "18.4": 4, "18.5": 5, "18.6": 20, "18.7": 3},
                         result["packages"])
        self.assertEqual(36, result["corpus"]["routes"])
        self.assertEqual(36, result["corpus"]["reachability_routes"])
        self.assertEqual(10, result["corpus"]["excluded_routes"])
        self.assertEqual(self.manifest["corpus"]["inventory"]["sha256"],
                         result["corpus"]["inventory_sha256"])
        self.assertEqual(self.manifest["corpus"]["applicability"]["sha256"],
                         result["corpus"]["applicability_sha256"])
        self.assertGreater(result["corpus"]["operations"], 50)
        self.assertIn("regulated B", result["scope"])
        self.assertIn("external admission", result["scope"])

    def test_intermediate_classification_is_recorded_per_interface(self):
        manifest = copy.deepcopy(self.manifest)
        binding = next(iter(manifest["corpus"]["routes"][0]["reachability"].values()))
        binding["outputs"]["intermediate"] = "consensus-committed"
        self.assertEqual("PASS", self.result(manifest)["status"])

    def test_exact_candidate_reference_and_locks_are_bound(self):
        for target, key, value in (
            ("candidate", "commit", "9" * 40),
            ("candidate", "tree", row.REFERENCE_TREE),
            ("reference", "commit", "8" * 40),
            ("reference", "tree", "7" * 40),
            ("reference", "locks", {"go.mod": "e" * 64, "go.sum": "f" * 64}),
        ):
            with self.subTest(target=target, key=key):
                manifest = copy.deepcopy(self.manifest)
                manifest[target][key] = value
                with self.assertRaises(ValueError):
                    self.result(manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest["candidate"]["locks"]["go.sum"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "receipt locks differ"):
            self.result(manifest)

    def test_exact_runtime_manifest_admission_and_entrypoint_are_bound(self):
        for target, field, value in (
            ("candidate", "runtime_sha256", "9" * 64),
            ("candidate", "manifest_sha256", self.reference["package"]["manifest_sha256"]),
            ("reference", "admission_sha256", self.candidate["package"]["admission_sha256"]),
        ):
            with self.subTest(target=target, field=field):
                manifest = copy.deepcopy(self.manifest)
                manifest[target]["package"][field] = value
                with self.assertRaises(ValueError):
                    self.result(manifest)
        for field, value in (("runtime_sha256", "9" * 64),
                             ("entrypoint", "operator/localnet/package/other.py"),
                             ("entrypoint_sha256", "not-a-digest")):
            with self.subTest(field=field):
                manifest = copy.deepcopy(self.manifest)
                manifest["runner"][field] = value
                with self.assertRaises(ValueError):
                    self.result(manifest)

    def test_test_scoped_missing_and_different_observations_are_refused(self):
        receipt = self.load_receipt("18.4")
        leg = receipt["cohorts"][0]["reference"]["modes"]["normal"]
        output = self.receipts["18.4"].parent / leg["output"]["file"]
        observed = json.loads(output.read_bytes())
        observed["supplier"] = "test_scoped"
        raw = self.encode(observed)
        output.write_bytes(raw)
        leg["output"]["sha256"] = hashlib.sha256(raw).hexdigest()
        self.rewrite_receipt("18.4", receipt)
        with self.assertRaisesRegex(ValueError, "not installed evidence"):
            self.result()

        self.setUp()
        receipt = self.load_receipt("18.7")
        leg = receipt["cohorts"][1]["reference"]["modes"]["race"]
        output = self.receipts["18.7"].parent / leg["output"]["file"]
        observed = json.loads(output.read_bytes())
        observed["steps"][2][equivalence.OBSERVATION_FIELDS[0]] = "0" * 64
        raw = self.encode(observed)
        output.write_bytes(raw)
        leg["output"]["sha256"] = hashlib.sha256(raw).hexdigest()
        self.rewrite_receipt("18.7", receipt)
        with self.assertRaisesRegex(ValueError, "ordinary comparison differs"):
            self.result()

    def test_package_contracts_reject_incomplete_rosters(self):
        valid = {
            "18.3": [{"id": name, "operations": list(operations)}
                     for name, operations in row.AC_OPERATIONS.items()],
            "18.4": [{"id": name, "operations": list(operations)}
                     for name, operations in row.RESTART_OPERATIONS.items()],
            "18.5": [{"id": name, "operations": list(operations)}
                     for name, operations in row.GUARDIAN_OPERATIONS.items()],
            "18.6": [{"id": name, "operations": list(operations)}
                     for name, operations in row.FAMILY_OPERATIONS.items()],
            "18.7": [{"id": route,
                      "operations": [f"{route}/{phase}" for phase in row.RECOVERY_PHASES]}
                     for route in row.RECOVERY_ROUTES],
        }
        for package_id, records in valid.items():
            row.package_contract(package_id, records)
            incomplete = copy.deepcopy(records)
            if package_id == "18.3":
                incomplete[0]["operations"].pop()
            elif package_id == "18.4":
                incomplete[1]["operations"].remove("cold_restart")
            elif package_id == "18.5":
                incomplete[-1]["operations"].remove("rollback")
            elif package_id == "18.6":
                incomplete.pop()
            else:
                incomplete[0]["operations"].pop()
            with self.subTest(package=package_id), self.assertRaises(ValueError):
                row.package_contract(package_id, incomplete)

    def test_regulated_or_protected_operation_never_gets_ordinary_credit(self):
        for value in ("B", "B.transfer", "b", "b.transfer", "regulated-transfer",
                      "protected/admin", "marked-account", "drwa-register"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "non-ordinary"):
                row.ordinary_only([value])
        row.ordinary_only(["unregulated.transfer", "unmarked.guard", "unprotected.account"])

    def test_each_package_requires_both_modes_installed_and_normatively_equal(self):
        for index, package_id in enumerate(row.PACKAGE_IDS):
            with self.subTest(package=package_id, condition="installed"):
                receipt = self.load_receipt(package_id)
                leg = receipt["cohorts"][0]["reference"]["modes"]["normal"]
                output = self.receipts[package_id].parent / leg["output"]["file"]
                observed = json.loads(output.read_bytes())
                observed["supplier"] = "test_scoped"
                raw = self.encode(observed)
                output.write_bytes(raw)
                leg["output"]["sha256"] = hashlib.sha256(raw).hexdigest()
                self.rewrite_receipt(package_id, receipt)
                with self.assertRaisesRegex(ValueError, "not installed evidence"):
                    self.result()
            self.setUp()

            with self.subTest(package=package_id, condition="both modes"):
                receipt = self.load_receipt(package_id)
                receipt["cohorts"][0]["candidate"]["modes"]["race"] = None
                self.rewrite_receipt(package_id, receipt)
                with self.assertRaises(ValueError):
                    self.result()
            self.setUp()

            with self.subTest(package=package_id, condition="all normative fields"):
                receipt = self.load_receipt(package_id)
                leg = receipt["cohorts"][0]["reference"]["modes"]["race"]
                output = self.receipts[package_id].parent / leg["output"]["file"]
                observed = json.loads(output.read_bytes())
                field = equivalence.OBSERVATION_FIELDS[index]
                observed["steps"][0][field] = "0" * 64
                raw = self.encode(observed)
                output.write_bytes(raw)
                leg["output"]["sha256"] = hashlib.sha256(raw).hexdigest()
                self.rewrite_receipt(package_id, receipt)
                with self.assertRaisesRegex(ValueError, "ordinary comparison differs"):
                    self.result()
            self.setUp()

    def test_all_eight_normative_outputs_reject_a_difference(self):
        for index, field in enumerate(equivalence.OBSERVATION_FIELDS):
            package_id = row.PACKAGE_IDS[index % len(row.PACKAGE_IDS)]
            with self.subTest(package=package_id, field=field):
                receipt = self.load_receipt(package_id)
                leg = receipt["cohorts"][0]["reference"]["modes"]["normal"]
                output = self.receipts[package_id].parent / leg["output"]["file"]
                observed = json.loads(output.read_bytes())
                observed["steps"][0][field] = "f" * 64
                raw = self.encode(observed)
                output.write_bytes(raw)
                leg["output"]["sha256"] = hashlib.sha256(raw).hexdigest()
                self.rewrite_receipt(package_id, receipt)
                with self.assertRaisesRegex(ValueError, "ordinary comparison differs"):
                    self.result()
            self.setUp()

    def test_18_8_requires_every_cohort_once_with_all_output_dimensions(self):
        for change in ("missing", "duplicate", "operation", "field", "classification",
                       "protocol-class", "witness", "witness-presence"):
            with self.subTest(change=change):
                manifest = copy.deepcopy(self.manifest)
                routes = manifest["corpus"]["routes"]
                if change == "missing":
                    routes.pop()
                elif change == "duplicate":
                    routes.append(copy.deepcopy(routes[0]))
                    routes[-1]["id"] = "different-id"
                elif change == "operation":
                    routes[0]["operations"].append("extra")
                elif change == "field":
                    next(iter(routes[0]["reachability"].values()))["outputs"].pop(
                        equivalence.OBSERVATION_FIELDS[0])
                elif change == "classification":
                    next(iter(routes[0]["reachability"].values()))["outputs"][
                        equivalence.OBSERVATION_FIELDS[0]] = "debug-only"
                elif change == "protocol-class":
                    next(iter(routes[0]["reachability"].values()))["outputs"][
                        "commitments"] = "observable-protocol"
                elif change == "witness":
                    next(iter(routes[0]["reachability"].values()))[
                        "access_witness"] = 1
                else:
                    next(iter(routes[0]["reachability"].values()))[
                        "access_witness"] = False
                with self.assertRaises(ValueError):
                    self.result(manifest)

    def test_witness_presence_is_compared_per_operation(self):
        for change in ("asymmetric", "symmetric-partial"):
            with self.subTest(change=change):
                receipt = self.load_receipt("18.3")
                cohort = receipt["cohorts"][0]
                targets = [cohort["reference"]["modes"]["normal"]]
                if change == "symmetric-partial":
                    targets = [cohort[side]["modes"]["normal"]
                               for side in ("candidate", "reference")]
                for leg in targets:
                    output = self.receipts["18.3"].parent / leg["output"]["file"]
                    observed = json.loads(output.read_bytes())
                    selected = observed["steps"] if change == "asymmetric" else observed["steps"][1:2]
                    for step in selected:
                        step["witness"] = None
                    raw = self.encode(observed)
                    output.write_bytes(raw)
                    leg["output"]["sha256"] = hashlib.sha256(raw).hexdigest()
                self.rewrite_receipt("18.3", receipt)
                if change == "asymmetric":
                    with self.assertRaisesRegex(ValueError, "witness"):
                        self.result()
                else:
                    self.assertEqual("PASS", self.result()["status"])
                self.setUp()

    def test_18_8_reconciles_every_p17_route_and_protected_disposition(self):
        for change in ("unclaimed", "reused", "operation", "protected-claimed",
                       "protected-ordinary", "ordinary-protected", "source", "class", "basis",
                       "counts", "missing-applicability", "inventory-link"):
            with self.subTest(change=change):
                manifest = copy.deepcopy(self.manifest)
                if change == "unclaimed":
                    manifest["corpus"]["routes"][0]["reachability"] = {}
                elif change == "reused":
                    manifest["corpus"]["routes"][1]["reachability"] = copy.deepcopy(
                        manifest["corpus"]["routes"][0]["reachability"])
                elif change == "operation":
                    name = next(iter(manifest["corpus"]["routes"][0]["reachability"]))
                    manifest["corpus"]["routes"][0]["reachability"][name][
                        "operations"] = ["not-observed"]
                elif change == "protected-claimed":
                    original = next(iter(
                        manifest["corpus"]["routes"][0]["reachability"].values()))
                    manifest["corpus"]["routes"][0]["reachability"] = {
                        "system_sc_dispatch|protected/registration": original}
                else:
                    inventory = json.loads(self.inventory.read_bytes())
                    applicability = json.loads(self.applicability.read_bytes())
                    if change == "protected-ordinary":
                        target = next(item for item in applicability["routes"]
                                      if item["id"] ==
                                      "system_sc_dispatch|protected/registration")
                        target["disposition"] = "ordinary"
                    elif change == "ordinary-protected":
                        applicability["routes"][0]["disposition"] = "excluded-protected"
                    elif change == "source":
                        applicability["sources"].pop(row.P17_SOURCES[0])
                    elif change == "class":
                        inventory["rows"][0]["class"] = "UNREVIEWED"
                    elif change == "basis":
                        inventory["rows"][0]["basis"] = ""
                    elif change == "counts":
                        layer = inventory["rows"][0]["layer"]
                        kind = inventory["rows"][0]["class"]
                        inventory["counts"][layer][kind] += 1
                    elif change == "inventory-link":
                        applicability["inventory_sha256"] = "0" * 64
                    else:
                        applicability["routes"].pop()
                    if change in ("class", "basis", "counts"):
                        self.rewrite_inventory(inventory)
                        manifest["corpus"]["inventory"] = copy.deepcopy(
                            self.manifest["corpus"]["inventory"])
                    else:
                        self.rewrite_applicability(applicability)
                        manifest["corpus"]["applicability"] = copy.deepcopy(
                            self.manifest["corpus"]["applicability"])
                with self.assertRaises(ValueError):
                    self.result(manifest)
                self.setUp()

    def test_newly_applicable_generated_route_requires_an_observation(self):
        applicability = json.loads(self.applicability.read_bytes())
        target = next(item for item in applicability["routes"]
                      if item["id"] == "builtin_factory|read-only/unrelated")
        target["disposition"] = "ordinary"
        self.rewrite_applicability(applicability)
        with self.assertRaisesRegex(ValueError, "does not compose every ordinary P17 route"):
            self.result()

    def test_receipt_and_nested_artifacts_cannot_be_reused(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["packages"][1]["receipt"] = copy.deepcopy(manifest["packages"][0]["receipt"])
        with self.assertRaisesRegex(ValueError, "reused"):
            self.result(manifest)
        manifest = copy.deepcopy(self.manifest)
        receipt = self.load_receipt("18.4")
        first = receipt["cohorts"][0]["candidate"]["modes"]["normal"]
        second = receipt["cohorts"][0]["reference"]["modes"]["normal"]
        second["events"] = copy.deepcopy(first["events"])
        self.rewrite_receipt("18.4", receipt)
        with self.assertRaisesRegex(ValueError, "reused"):
            self.result()

    def test_non_object_package_receipt_fails_closed(self):
        path = self.receipts["18.3"]
        path.write_bytes(b"[]")
        record = self.manifest["packages"][0]
        record["receipt"] = self.reference_artifact(path)
        with self.assertRaisesRegex(ValueError, "not structured"):
            self.result()

    def test_18_2_runner_is_exact_and_shared_by_every_pair(self):
        for change in ("top", "source", "digest", "module-source", "module-digest",
                       "entrypoint-source", "entrypoint-digest"):
            with self.subTest(change=change):
                manifest = copy.deepcopy(self.manifest)
                if change == "top":
                    manifest["runner"]["source"] = "runner.py"
                else:
                    runner = manifest["packages"][0]["execution"]["runner"]
                    if change == "source":
                        runner["source"] = "other/sp218_observations.py"
                    elif change == "digest":
                        runner["sha256"]["reference"] = "3" * 64
                    elif change == "module-source":
                        runner["module"] = "other/sp218_observations.py"
                    elif change == "module-digest":
                        runner["module_sha256"]["candidate"] = "3" * 64
                    elif change == "entrypoint-source":
                        runner["entrypoint"] = "other/upstream-reference.py"
                    else:
                        runner["entrypoint_sha256"] = "3" * 64
                with self.assertRaises(ValueError):
                    self.result(manifest)

    def test_independently_sealed_runner_modules_are_not_assumed_equal(self):
        result = self.result()
        self.assertNotEqual(result["runner"]["module_sha256"]["candidate"],
                            result["runner"]["module_sha256"]["reference"])
        manifest = copy.deepcopy(self.manifest)
        manifest["runner"]["module_sha256"]["reference"] = "2" * 64
        with self.assertRaisesRegex(ValueError, "reference sealed runner bytes differ"):
            self.result(manifest)

    def test_each_package_execution_selection_and_sources_are_exact(self):
        for package_id in row.PACKAGE_IDS:
            for field, value in (("package", "different.test/package"),
                                 ("tests", ["TestDifferent"]),
                                 ("sources", {"different.go": "1" * 64})):
                with self.subTest(package=package_id, field=field):
                    manifest = copy.deepcopy(self.manifest)
                    record = next(item for item in manifest["packages"]
                                  if item["id"] == package_id)
                    record["execution"][field] = value
                    with self.assertRaises(ValueError):
                        self.result(manifest)

    def test_schema_package_order_and_unknown_fields_fail_closed(self):
        mutations = []
        changed = copy.deepcopy(self.manifest)
        changed["schema"] = "sp218-ordinary-row-v0"
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["packages"].reverse()
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["packages"][0] = "18.3"
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["unexpected"] = True
        mutations.append(changed)
        changed = copy.deepcopy(self.manifest)
        changed["corpus"]["id"] = "18.7"
        mutations.append(changed)
        for manifest in mutations:
            with self.assertRaises(ValueError):
                self.result(manifest)

    def test_command_line_emits_bound_result_and_fails_closed(self):
        path = self.base / "row.json"
        raw = self.encode(self.manifest)
        path.write_bytes(raw)
        output = io.StringIO()
        with redirect_stdout(output):
            row.main(["--manifest", str(path)])
        result = json.loads(output.getvalue())
        self.assertEqual("PASS", result["status"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), result["manifest_sha256"])

        broken = copy.deepcopy(self.manifest)
        broken["packages"][0] = "18.3"
        path.write_bytes(self.encode(broken))
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
            row.main(["--manifest", str(path)])
        self.assertEqual(1, raised.exception.code)
        self.assertEqual("SP2-18 ordinary package unavailable or different\n", error.getvalue())


if __name__ == "__main__":
    unittest.main()
