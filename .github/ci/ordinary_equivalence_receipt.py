"""Compare independently bound ordinary named-test receipts offline.

No execution or subject authentication is performed. Outputs are optional
caller-supplied canonical ordinary observations, never extracted from logs.
"""

import argparse
import hashlib
import json
from pathlib import Path

import named_test_receipt
import ordinary_package_profile
from ordinary_pair_receipt import hex_digest, identities, keys, read_artifact, require


MODES = ("normal", "race")
SIDES = ("candidate", "reference", "third")
# Part A 13.2: normative ordinary comparisons; witness is diagnostic only.
OBSERVATION_FIELDS = (
    "result", "error_code", "gas", "ordinary_delta", "ordinary_state",
    "intermediate", "commitments", "events",
)
STRUCTURED = "ordinary-equivalence-receipt-v2"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def subject(item):
    keys(item, ("revision", "locks", "sources", "modes"))
    require(hex_digest(item["revision"], 40), "invalid revision")
    keys(item["locks"], ("go.mod", "go.sum"))
    identities(item["locks"])
    identities(item["sources"])
    keys(item["modes"], MODES)


def observation(raw):
    """Read declared field digests, preserving operation and output order.

    Encoding and capture belong to the supplier. This is an evidence-interface
    check, not an authenticator or a replacement for the native oracle.
    """
    item = json.loads(raw, object_pairs_hook=unique_object)
    keys(item, ("schema", "supplier", "prestate_sha256", "steps"))
    require(item["schema"] == "ordinary-observation-v1", "unknown observation schema")
    require(item["supplier"] in ("test_scoped", "installed"), "unknown supplier scope")
    require(hex_digest(item["prestate_sha256"]), "invalid prestate identity")
    steps = item["steps"]
    require(isinstance(steps, list) and bool(steps), "missing observation steps")
    names = set()
    for step in steps:
        keys(step, ("id", *OBSERVATION_FIELDS, "witness"))
        name = step["id"]
        require(isinstance(name, str) and bool(name) and name.isprintable()
                and name not in names, "invalid or repeated operation id")
        names.add(name)
        require(all(hex_digest(step[field]) for field in OBSERVATION_FIELDS),
                "incomplete ordinary observation")
        require(step["witness"] is None or hex_digest(step["witness"]),
                "invalid optional witness")
    return item


def verify_leg(leg, base, seen, package, tests, structured=False):
    if leg is None:
        return None
    keys(leg, ("exit", "events", "profile", "output"))
    code = leg["exit"]
    require(type(code) is int, "invalid command exit")
    event = read_artifact(base, leg["events"], seen)
    result = {"exit": code, "events_sha256": leg["events"]["sha256"],
              "status": "nonpassing" if code else "pass",
              "profile_sha256": None, "output_sha256": None,
              "named_pass": None}
    if leg["profile"] is not None:
        raw = read_artifact(base, leg["profile"], seen)
        ordinary_package_profile.validate(raw, package)
        result["profile_sha256"] = leg["profile"]["sha256"]
    if leg["output"] is not None:
        raw = read_artifact(base, leg["output"], seen)
        result["output_sha256"] = hashlib.sha256(raw).hexdigest()
        if structured:
            result["observation"] = observation(raw)
    if code == 0:
        require(result["profile_sha256"] is not None, "missing profile for passed leg")
        result["named_pass"] = named_test_receipt.verify(event, package, tests, code)
    return result


def compare_observations(left, right, expected):
    if (left is None or right is None or left["exit"] != 0 or right["exit"] != 0
            or "observation" not in left or "observation" not in right):
        return None
    a, b = left["observation"], right["observation"]
    prestate_equal = a["prestate_sha256"] == b["prestate_sha256"]
    left_ids = [step["id"] for step in a["steps"]]
    right_ids = [step["id"] for step in b["steps"]]
    sequence_equal = left_ids == right_ids
    expected_sequence_equal = left_ids == expected and right_ids == expected
    steps = []
    if sequence_equal:
        for x, y in zip(a["steps"], b["steps"]):
            fields = {field: x[field] == y[field] for field in OBSERVATION_FIELDS}
            witness = (None if x["witness"] is None or y["witness"] is None
                       else x["witness"] == y["witness"])
            steps.append({"id": x["id"], "fields": fields, "witness_equal": witness})
    return {
        "declared_suppliers": [a["supplier"], b["supplier"]],
        "prestate_equal": prestate_equal, "sequence_equal": sequence_equal,
        "expected_sequence_equal": expected_sequence_equal,
        "steps": steps,
        "normative_equal": prestate_equal and expected_sequence_equal and all(
            all(step["fields"].values()) for step in steps),
    }


def compare(left, right):
    if left is None or right is None:
        return {"status": "not_supplied", "exit_equal": None,
                "named_pass": None, "output_equal": None}
    both_pass = left["exit"] == right["exit"] == 0
    output_equal = None
    if both_pass and left["output_sha256"] is not None and right["output_sha256"] is not None:
        output_equal = left["output_sha256"] == right["output_sha256"]
    return {"status": "measured" if both_pass else "nonpassing",
            "exit_equal": left["exit"] == right["exit"],
            "named_pass": both_pass, "output_equal": output_equal}


def verify(manifest, base):
    keys(manifest, ("schema", "cohorts"))
    require(manifest["schema"] in ("ordinary-equivalence-receipt-v1", STRUCTURED),
            "unknown schema")
    structured = manifest["schema"] == STRUCTURED
    cohorts = manifest["cohorts"]
    require(isinstance(cohorts, list) and bool(cohorts), "empty cohort list")
    base = base.resolve()
    seen = set()
    labels = set()
    results = []
    for cohort in cohorts:
        fields = ("id", "package", "tests", *SIDES)
        keys(cohort, (*fields, "operations") if structured else fields)
        expected = cohort["operations"] if structured else None
        if structured:
            require(isinstance(expected, list) and bool(expected)
                    and all(isinstance(x, str) and bool(x) and x.isprintable()
                            for x in expected)
                    and len(set(expected)) == len(expected), "invalid expected operation roster")
        label, package, tests = (cohort[k] for k in ("id", "package", "tests"))
        require(isinstance(label, str) and bool(label) and label.isprintable()
                and label not in labels, "invalid or repeated cohort id")
        labels.add(label)
        require(isinstance(package, str) and bool(package) and package.isprintable()
                and not any(c.isspace() for c in package), "invalid package")
        require(isinstance(tests, list), "invalid named test list")
        named_test_receipt.expected_names(tests)
        for side in ("candidate", "reference"):
            subject(cohort[side])
        require(cohort["candidate"]["revision"] != cohort["reference"]["revision"],
                "identical counterpart revision")
        shared = cohort["candidate"]["sources"]
        require(shared == cohort["reference"]["sources"], "declared source or fixture mismatch")
        if cohort["third"] is not None:
            subject(cohort["third"])
            require(shared == cohort["third"]["sources"], "declared third-leg source mismatch")

        sides = {}
        for side in SIDES:
            item = cohort[side]
            if item is None:
                sides[side] = None
                continue
            sides[side] = {
                "revision": item["revision"], "locks": item["locks"],
                "modes": {mode: verify_leg(item["modes"][mode], base, seen, package, tests, structured)
                          for mode in MODES},
            }

        def leg(side, mode):
            return None if sides[side] is None else sides[side]["modes"][mode]

        def pair(a, b, mode):
            left, right = leg(a, mode), leg(b, mode)
            result = compare(left, right)
            if structured:
                result["ordinary_observation"] = compare_observations(left, right, expected)
            return result

        record = {
            "id": label, "package": package, "tests": tests,
            "declared_shared_sources": shared, "subjects": sides,
            "candidate_reference": {m: pair("candidate", "reference", m)
                                    for m in MODES},
            "candidate_third": {m: pair("candidate", "third", m)
                                for m in MODES},
            "reference_third": {m: pair("reference", "third", m)
                                for m in MODES},
        }
        if structured:
            record["operations"] = expected
        results.append(record)
    return {"schema": ("ordinary-equivalence-receipt-result-v2" if structured
                       else "ordinary-equivalence-receipt-result-v1"), "cohorts": results,
            "scope": (
                "declared provenance and named assertions only; optional canonical output "
                + ("and observation field equality, " if structured else "byte equality, ")
                + "not an independent operational oracle or qualification"
            )}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        raw = args.manifest.read_bytes()
        result = verify(json.loads(raw, object_pairs_hook=unique_object), args.manifest.parent)
    except (ValueError, OSError):
        parser.exit(1, "ordinary equivalence receipt unavailable or invalid\n")
    result["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
