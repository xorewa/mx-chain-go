"""Verify the complete SP2-18 ordinary-equivalence package, offline.

The verifier consumes already-captured package receipts.  It never starts a
node, signs or submits a transaction, authenticates provenance, or upgrades a
test-scoped observation to installed evidence.  A passing result requires
receipts declaring installed observations for both the pinned upstream
reference and exact candidate in normal and race modes, followed by complete
18.8 composition.  External admission must authenticate those declarations.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re

import ordinary_equivalence_receipt as equivalence
from ordinary_pair_receipt import identities, keys, read_artifact, require


SCHEMA = "sp218-ordinary-row-v1"
REFERENCE_COMMIT = "5123176d1fa9237e52df2680d4e8bbcdc3ceb11a"
REFERENCE_TREE = "d25f0246d6904754fee4b9270c7baec495366a2d"
REFERENCE_LOCKS = {
    "go.mod": "ded026c6e6d1d6759758df383e84f59da53014c9039d38f6ab7190eb21106b88",
    "go.sum": "033e7725f812a1498d6839cac047213114df3eb111fb569fec59f2f174ca920b",
}
RUNNER_SOURCE = "operator/localnet/package/lifecycle/sp218_observations.py"
RUNNER_ENTRYPOINT = "operator/localnet/package/upstream-reference.py"
RUNNER_MODULE = "ordinary-runner-source/packages/multiversx-execution-driver/sp218_observations.py"
P17_SOURCES = (
    "factory/core/qual_sp268_p17_reachability_test.go",
    "factory/core/qual_sp268_p17_reachability_gen_test.go",
    "factory/core/qual_sp268_i2_behavioural_evidence_test.go",
    "factory/core/qual_sp268_inventory_pin_test.go",
    "factory/core/qual_drwa_p17_inventory_test.go",
    "factory/core/qual_drwa_p17_routes_test.go",
    "testscommon/testdata/drwa/t10/inventory_01.json",
    "testscommon/testdata/drwa/t10/routes_01.json",
)
# These classes have no ordinary twin.  DENY, GATE and PROTECTED_ADMIN are
# deliberately absent: their shared native interfaces still need an ordinary
# comparison even though their regulated-token disposition is protected.
PROTECTED_CLASSES = ("DRWA_DRIVER", "PROTECTED_CALLBACK", "PROTECTED_GUARD",
                     "PROTECTED_LEASE", "PROTECTED_ORIGINAL",
                     "PROTECTED_RESERVED", "PROTECTED_SELF_AUTH")
P17_CLASSES = ("CLASSIFIED_DISPATCH", "DESTINATION_ADMISSION", "WRAPPER",
               "PROTECTED_LEASE", "DRWA_DRIVER", "PROTECTED_CALLBACK",
               "PROTECTED_RESERVED", "PROTECTED_SELF_AUTH", "PROTECTED_ORIGINAL",
               "PROTECTED_GUARD", "QUERY", "SIMULATION", "RAW_SUBMISSION",
               "READ_ONLY", "NO_TOKEN_EFFECT", "NO_TOKEN_DISPATCH", "GATE",
               "PROTECTED_ADMIN", "DENY", "OUT_OF_SCOPE")
P17_LAYERS = ("system_sc_dispatch", "builtin_factory", "system_contracts",
              "system_sc_effects", "vm_entry_sites", "wasm_vm_builtin_sites",
              "tx_type_routes", "api_routes", "drwa_named_builtins",
              "drwa_meta_endpoints", "curated_routes")
PACKAGE_IDS = ("18.3", "18.4", "18.5", "18.6", "18.7")
CLASSIFICATIONS = ("consensus-committed", "observable-protocol")
AC_OPERATIONS = {
    "ac-supply": ("A", "C", "A.roles", "A.mint", "A.burn", "C.roles", "C.mint", "C.burn"),
    "ac-pause": ("A", "C", "A.pause", "A.unpause", "C.pause", "C.unpause"),
    "ac-roles": ("A", "C", "A.roles_other", "A.roles_remove", "C.roles_other", "C.roles_remove"),
    "ac-control": ("A", "C", "A.control.transfer", "A.freeze", "A.unfreeze",
                   "C.control.transfer", "C.freeze", "C.unfreeze", "ordinary.multi"),
}
FAMILIES = ("nft", "sft", "meta", "dnft", "dsft", "dmeta",
            "allsft", "alldnft", "alldsft", "alldmeta")
RECOVERY_PHASES = ("before-restart", "restart-retained", "restart-new",
                   "before-reassignment", "reassignment-retained", "reassignment-new")
RECOVERY_ROUTES = ("same-shard", "cross-shard", "relayed")
RESTART_ROLE_SLOTS = ("observer0", "validator2", "observer1", "validator4",
                      "observer2", "validator6", "observer3", "validator0")
RESTART_OPERATIONS = {
    "role-mode-config": (*RESTART_ROLE_SLOTS, "selected-config"),
    "restart-same": ("A", "A.pre.same", "before_restart", "cold_restart",
                     "after_restart", "A.post.same"),
    "restart-cross": ("A", "A.pre.cross", "before_restart", "cold_restart",
                      "after_restart", "A.post.cross"),
    "restart-relay": ("A", "A.pre.relay", "before_restart", "cold_restart",
                      "after_restart", "A.post.relay"),
}
GUARDIAN_OPERATIONS = {
    "guardian-active": ("guardian.set", "guardian.activate", "guardian.guard",
                        "guardian.replace", "guardian.unguard"),
    "guardian-transfer": ("A", "A.pre.same", "guardian.set", "guardian.activate",
                          "guardian.guard", "guardian.transfer", "guardian.unguard"),
    "guardian-delayed": ("guardian.set", "guardian.activate", "guardian.guard",
                         "guardian.unguard", "guardian.delayed_replace"),
    "guardian-delayed-activation": ("guardian.set", "guardian.activate",
                                    "guardian.delayed_replace",
                                    "guardian.delayed_activate"),
    # Part A 6198-6202 requires these refusal/constraint observations in
    # addition to the retained positive lifecycle segments.
    "guardian-constraints": ("guard_without_active", "guard_before_activation",
                             "insufficient_guard_gas", "invalid_guardian_signature",
                             "native_relay_constraint", "rollback"),
}


def family_operations(family, kind):
    prefix = family.upper()
    if kind == "metadata":
        operations = [prefix]
        if not family.startswith("all"):
            operations.append(f"{prefix}.roles")
        operations.append(f"{prefix}.create")
        if family not in ("nft", "dnft", "alldnft"):
            operations.append(f"{prefix}.add")
        operations.extend(f"{prefix}.to_{route}" for route in ("remote1", "remote2", "same"))
        return tuple(operations)
    return (prefix, *(f"{prefix}.{action}_{route}"
                      for route in ("remote1", "remote2", "same")
                      for action in ("role", "unrole")))


FAMILY_OPERATIONS = {f"{family}-{kind}": family_operations(family, kind)
                     for family in FAMILIES for kind in ("metadata", "roles")}


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def revision(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def subject(value, reference=False):
    keys(value, ("commit", "tree", "locks", "package"))
    require(revision(value["commit"]) and revision(value["tree"]), "invalid subject identity")
    keys(value["locks"], ("go.mod", "go.sum"))
    require(all(digest(item) for item in value["locks"].values()), "invalid subject locks")
    keys(value["package"], ("manifest_sha256", "admission_sha256", "runtime_sha256"))
    require(all(digest(item) for item in value["package"].values()),
            "invalid subject package binding")
    if reference:
        require(value["commit"] == REFERENCE_COMMIT and value["tree"] == REFERENCE_TREE,
                "pinned reference differs")
        require(value["locks"] == REFERENCE_LOCKS, "pinned reference locks differ")
    else:
        require(value["commit"] != REFERENCE_COMMIT, "candidate is the reference")


def artifact_paths(manifest, base):
    """Return every nested receipt artifact path for cross-package uniqueness."""
    paths = []
    for cohort in manifest["cohorts"]:
        for side in ("candidate", "reference", "third"):
            item = cohort[side]
            if item is None:
                continue
            for mode in equivalence.MODES:
                leg = item["modes"][mode]
                if leg is None:
                    continue
                for field in ("events", "profile", "output"):
                    artifact = leg[field]
                    if artifact is None:
                        continue
                    rel = Path(artifact["file"])
                    require(not rel.is_absolute() and ".." not in rel.parts,
                            "package artifact outside receipt directory")
                    paths.append((base / rel).resolve())
    return paths


def witness_availability(manifest, base):
    """Reconcile per-arm witness presence after the receipt validated bytes."""
    availability = {}
    seen = set()
    for cohort in manifest["cohorts"]:
        for mode in equivalence.MODES:
            present = []
            for side in ("candidate", "reference"):
                leg = cohort[side]["modes"][mode]
                require(leg is not None, "paired ordinary mode missing")
                artifact = leg["output"]
                require(artifact is not None, "witness source observation missing")
                observed = equivalence.observation(read_artifact(base, artifact, seen))
                present.append({step["id"]: step["witness"] is not None
                                for step in observed["steps"]})
            require(present[0] == present[1], "paired access-witness availability differs")
            availability[cohort["id"], mode] = present[0]
    return availability


def installed_pair(row, package_id, candidate, reference):
    require(row["subjects"]["third"] is None, "third leg is not part of SP2-18")
    require(row["subjects"]["candidate"]["revision"] == candidate["commit"]
            and row["subjects"]["reference"]["revision"] == reference["commit"],
            "receipt revision differs")
    require(row["subjects"]["candidate"]["locks"] == candidate["locks"]
            and row["subjects"]["reference"]["locks"] == reference["locks"],
            "receipt locks differ")
    for mode in equivalence.MODES:
        pair = row["candidate_reference"][mode]
        require(pair["status"] == "measured" and pair["named_pass"] is True,
                f"{package_id} {mode} named pair did not pass")
        observed = pair["ordinary_observation"]
        require(observed is not None, f"{package_id} {mode} observation missing")
        require(observed["declared_suppliers"] == ["installed", "installed"],
                f"{package_id} {mode} is not installed evidence")
        require(observed["normative_equal"] is True
                and observed["prestate_equal"] is True
                and observed["expected_sequence_equal"] is True,
                f"{package_id} {mode} ordinary comparison differs")
        require(all(set(step["fields"]) == set(equivalence.OBSERVATION_FIELDS)
                    and all(step["fields"].values()) for step in observed["steps"]),
                f"{package_id} {mode} output dimensions differ")


def ordinary_only(operations):
    for operation in operations:
        lowered = operation.lower()
        require(re.search(r"\b(regulated|protected|marked)\b", lowered) is None
                and "drwa" not in lowered
                and lowered != "b" and not lowered.startswith("b."),
                "non-ordinary operation in SP2-18 package")


def package_contract(package_id, cohorts):
    by_id = {row["id"]: tuple(row["operations"]) for row in cohorts}
    require(len(by_id) == len(cohorts), f"{package_id} duplicate cohort")
    for operations in by_id.values():
        ordinary_only(operations)
    if package_id == "18.3":
        require(by_id == AC_OPERATIONS, "18.3 A/C roster differs")
    elif package_id == "18.4":
        require(by_id == RESTART_OPERATIONS, "18.4 mode/config or restart roster differs")
    elif package_id == "18.5":
        require(by_id == GUARDIAN_OPERATIONS, "18.5 guardian lifecycle roster differs")
    elif package_id == "18.6":
        require(by_id == FAMILY_OPERATIONS, "18.6 all-family operation roster differs")
    elif package_id == "18.7":
        require(set(by_id) == set(RECOVERY_ROUTES), "18.7 recovery route roster differs")
        for route in RECOVERY_ROUTES:
            require(by_id[route] == tuple(f"{route}/{phase}" for phase in RECOVERY_PHASES),
                    "18.7 recovery phase roster differs")


def verify_package(record, base, candidate, reference, runner, seen):
    keys(record, ("id", "execution", "receipt"))
    package_id = record["id"]
    require(package_id in PACKAGE_IDS, "unknown SP2-18 package")
    execution = record["execution"]
    keys(execution, ("package", "tests", "sources", "runner"))
    identities(execution["sources"])
    require(execution["runner"] == runner, f"{package_id} paired runner identity differs")
    raw = read_artifact(base, record["receipt"], seen)
    receipt_path = (base / record["receipt"]["file"]).resolve()
    manifest = json.loads(raw, object_pairs_hook=equivalence.unique_object)
    require(isinstance(manifest, dict) and manifest.get("schema") == equivalence.STRUCTURED,
            f"{package_id} receipt is not structured")
    result = equivalence.verify(manifest, receipt_path.parent)
    witnesses = witness_availability(manifest, receipt_path.parent)
    nested = artifact_paths(manifest, receipt_path.parent)
    require(len(nested) == len(set(nested)) and not set(nested).intersection(seen),
            "artifact reused across SP2-18 packages")
    seen.update(nested)
    for row in result["cohorts"]:
        require(row["package"] == execution["package"]
                and row["tests"] == execution["tests"]
                and row["declared_shared_sources"] == execution["sources"],
                f"{package_id} execution binding differs")
        installed_pair(row, package_id, candidate, reference)
        row["witness_available"] = {mode: witnesses[row["id"], mode]
                                    for mode in equivalence.MODES}
    package_contract(package_id, result["cohorts"])
    return result["cohorts"]


def inventory(record, base, seen):
    raw = read_artifact(base, record, seen)
    item = json.loads(raw, object_pairs_hook=equivalence.unique_object)
    keys(item, ("counts", "rows"))
    require(isinstance(item["counts"], dict)
            and all(isinstance(layer, str) and isinstance(classes, dict) and bool(classes)
                    and all(kind in P17_CLASSES and type(total) is int and total > 0
                            for kind, total in classes.items())
                    for layer, classes in item["counts"].items()),
            "invalid generated P17 counts")
    require(isinstance(item["rows"], list) and bool(item["rows"]),
            "empty generated P17 inventory")
    routes = {}
    counts = {}
    for route in item["rows"]:
        keys(route, ("layer", "key", "class", "basis", "test"))
        require(all(isinstance(route[field], str) and route[field].strip()
                    and route[field].isprintable()
                    for field in ("layer", "key", "basis", "test")),
                "invalid generated P17 row")
        name = route["layer"] + "|" + route["key"]
        require(name not in routes, "duplicate generated P17 route")
        require(route["class"] in P17_CLASSES,
                "invalid reachability class")
        routes[name] = route
        counts.setdefault(route["layer"], {})
        counts[route["layer"]][route["class"]] = \
            counts[route["layer"]].get(route["class"], 0) + 1
    require(set(counts) == set(P17_LAYERS) and item["counts"] == counts,
            "generated P17 inventory counts differ")
    return routes


def applicability(record, base, seen, generated, inventory_sha256):
    raw = read_artifact(base, record, seen)
    item = json.loads(raw, object_pairs_hook=equivalence.unique_object)
    keys(item, ("schema", "inventory_sha256", "sources", "routes"))
    require(item["schema"] == "sp218-ordinary-applicability-v1",
            "unknown ordinary applicability schema")
    require(item["inventory_sha256"] == inventory_sha256,
            "ordinary applicability reviewed a different P17 inventory")
    identities(item["sources"])
    require(set(item["sources"]) == set(P17_SOURCES), "P17 source binding differs")
    require(isinstance(item["routes"], list), "invalid ordinary applicability roster")
    reviewed = {}
    for route in item["routes"]:
        keys(route, ("id", "disposition", "basis"))
        name = route["id"]
        require(isinstance(name, str) and name in generated and name not in reviewed,
                "invalid or duplicate applicability route")
        require(route["disposition"] in ("ordinary", "excluded-protected", "not-applicable")
                and isinstance(route["basis"], str) and route["basis"].strip()
                and route["basis"].isprintable(),
                "invalid reachability disposition")
        protected = generated[name]["class"] in PROTECTED_CLASSES
        require(not protected or route["disposition"] == "excluded-protected",
                "protected reachability route has ordinary credit")
        require(protected or route["disposition"] != "excluded-protected",
                "ordinary reachability route mislabeled protected")
        reviewed[name] = {**generated[name], **route}
    require(set(reviewed) == set(generated),
            "ordinary applicability does not classify every generated P17 route")
    return reviewed


def verify_corpus(corpus, packages, base, seen):
    keys(corpus, ("id", "inventory", "applicability", "routes"))
    require(corpus["id"] == "18.8", "ordinary corpus package missing")
    generated = inventory(corpus["inventory"], base, seen)
    reachability = applicability(corpus["applicability"], base, seen, generated,
                                 corpus["inventory"]["sha256"])
    required_routes = {name for name, row in reachability.items()
                       if row["disposition"] == "ordinary"}
    routes = corpus["routes"]
    require(isinstance(routes, list) and bool(routes), "empty ordinary corpus")
    expected = {(package_id, row["id"]): row
                for package_id, rows in packages.items() for row in rows}
    observed = {}
    corpus_ids = set()
    claimed_routes = set()
    for route in routes:
        keys(route, ("id", "package", "cohort", "operations", "reachability"))
        require(isinstance(route["id"], str) and route["id"] and route["id"] not in corpus_ids,
                "invalid or duplicate corpus route")
        corpus_ids.add(route["id"])
        key = (route["package"], route["cohort"])
        require(key in expected and key not in observed, "unknown or repeated corpus cohort")
        operations = tuple(route["operations"])
        require(operations == tuple(expected[key]["operations"]),
                "corpus operation roster differs")
        claimed = route["reachability"]
        require(isinstance(claimed, dict) and bool(claimed)
                and all(isinstance(name, str) and name in required_routes
                        and isinstance(binding, dict)
                        and set(binding) == {"operations", "outputs", "access_witness"}
                        and isinstance(binding["operations"], list)
                        and bool(binding["operations"])
                        and len(set(binding["operations"])) == len(binding["operations"])
                        and set(binding["operations"]).issubset(operations)
                        and isinstance(binding["outputs"], dict)
                        and set(binding["outputs"]) == set(equivalence.OBSERVATION_FIELDS)
                        and all(value in CLASSIFICATIONS
                                for value in binding["outputs"].values())
                        and binding["outputs"]["commitments"] == "consensus-committed"
                        and binding["outputs"]["events"] == "observable-protocol"
                        and type(binding["access_witness"]) is bool
                        for name, binding in claimed.items()),
                "invalid ordinary reachability claim")
        require(not set(claimed).intersection(claimed_routes),
                "ordinary reachability route reused")
        claimed_routes.update(claimed)
        for mode in equivalence.MODES:
            require(all(expected[key]["witness_available"][mode][operation]
                        == binding["access_witness"]
                        for binding in claimed.values()
                        for operation in binding["operations"]),
                    "access-witness availability differs")
        observed[key] = operations
    require(set(observed) == set(expected), "18.8 does not compose every accepted cohort")
    require(claimed_routes == required_routes, "18.8 does not compose every ordinary P17 route")
    return {"routes": len(routes), "operations": sum(len(value) for value in observed.values()),
            "reachability_routes": len(required_routes),
            "excluded_routes": len(reachability) - len(required_routes),
            "inventory_sha256": corpus["inventory"]["sha256"],
            "applicability_sha256": corpus["applicability"]["sha256"]}


def verify(manifest, base):
    keys(manifest, ("schema", "candidate", "reference", "runner", "packages", "corpus"))
    require(manifest["schema"] == SCHEMA, "unknown SP2-18 row schema")
    candidate, reference = manifest["candidate"], manifest["reference"]
    subject(candidate)
    subject(reference, reference=True)
    require(candidate["commit"] != reference["commit"] and candidate["tree"] != reference["tree"],
            "candidate and reference identities are not distinct")
    runner = manifest["runner"]
    keys(runner, ("source", "sha256", "module", "module_sha256",
                  "runtime_sha256", "entrypoint", "entrypoint_sha256"))
    require(runner["source"] == RUNNER_SOURCE and runner["module"] == RUNNER_MODULE
            and runner["entrypoint"] == RUNNER_ENTRYPOINT
            and digest(runner["entrypoint_sha256"]), "invalid paired runner identity")
    for field in ("sha256", "module_sha256", "runtime_sha256"):
        keys(runner[field], ("candidate", "reference"))
        require(all(digest(runner[field][side]) for side in ("candidate", "reference")),
                "invalid paired runner identity")
    for side, subject_record in (("candidate", candidate), ("reference", reference)):
        require(subject_record["package"]["runtime_sha256"] == runner["runtime_sha256"][side]
                and runner["sha256"][side] == runner["module_sha256"][side],
                f"{side} sealed runner bytes differ")
    require(candidate["package"]["manifest_sha256"]
            != reference["package"]["manifest_sha256"]
            and candidate["package"]["admission_sha256"]
            != reference["package"]["admission_sha256"],
            "subject package identities are not distinct")
    records = manifest["packages"]
    require(isinstance(records, list) and all(isinstance(item, dict) for item in records)
            and [item.get("id") for item in records] == list(PACKAGE_IDS),
            "18.3-18.7 package order or completeness differs")
    base = base.resolve()
    seen = set()
    packages = {record["id"]: verify_package(record, base, candidate, reference, runner, seen)
                for record in records}
    corpus = verify_corpus(manifest["corpus"], packages, base, seen)
    return {"schema": "sp218-ordinary-row-result-v1", "status": "PASS",
            "candidate": {"commit": candidate["commit"], "tree": candidate["tree"],
                          "manifest_sha256": candidate["package"]["manifest_sha256"],
                          "admission_sha256": candidate["package"]["admission_sha256"]},
            "reference": {"commit": reference["commit"], "tree": reference["tree"],
                          "manifest_sha256": reference["package"]["manifest_sha256"],
                          "admission_sha256": reference["package"]["admission_sha256"]},
    "runner": {"runtime_sha256": runner["runtime_sha256"],
                       "source_sha256": runner["sha256"],
                       "module_sha256": runner["module_sha256"],
                       "entrypoint_sha256": runner["entrypoint_sha256"]},
            "packages": {name: len(rows) for name, rows in packages.items()},
            "corpus": corpus,
            "scope": ("declared installed ordinary observations only; external admission and "
                      "provenance required; regulated B and protected execution excluded")}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        raw = args.manifest.read_bytes()
        result = verify(json.loads(raw, object_pairs_hook=equivalence.unique_object),
                        args.manifest.parent)
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError):
        parser.exit(1, "SP2-18 ordinary package unavailable or different\n")
    result["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
