"""Build an ordinary observation from independently captured, locked artifacts.

This offline adapter performs no native execution or encoding. Its supplier
must provide the exact bytes for every field; no defaults or inference.
"""
import argparse
import hashlib
import json
from pathlib import Path

from ordinary_equivalence_receipt import OBSERVATION_FIELDS, observation, unique_object
from ordinary_pair_receipt import keys, read_artifact, require


def capture(manifest, base):
    keys(manifest, ("schema", "supplier", "prestate", "operations", "steps"))
    require(manifest["schema"] == "ordinary-capture-manifest-v1", "unknown capture schema")
    require(manifest["supplier"] in ("test_scoped", "installed"), "unknown supplier scope")
    roster = manifest["operations"]
    require(isinstance(roster, list) and bool(roster)
            and all(isinstance(x, str) and x and x.isprintable() for x in roster)
            and len(set(roster)) == len(roster), "invalid expected operation roster")
    steps = manifest["steps"]
    require(isinstance(steps, list) and len(steps) == len(roster), "incomplete capture")
    base = base.resolve()
    seen = set()

    def digest(ref):
        return hashlib.sha256(read_artifact(base, ref, seen)).hexdigest()

    result = {"schema": "ordinary-observation-v1",
              "supplier": manifest["supplier"],
              "prestate_sha256": digest(manifest["prestate"]), "steps": []}
    for expected, step in zip(roster, steps):
        keys(step, ("id", *OBSERVATION_FIELDS, "witness"))
        require(step["id"] == expected, "unexpected operation order")
        item = {"id": expected, **{field: digest(step[field]) for field in OBSERVATION_FIELDS},
                "witness": None if step["witness"] is None else digest(step["witness"])}
        result["steps"].append(item)
    # Use the exact consumer contract, including duplicate/member validation.
    return observation(json.dumps(result).encode())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        raw = args.manifest.read_bytes()
        result = capture(json.loads(raw, object_pairs_hook=unique_object), args.manifest.parent)
    except (ValueError, OSError):
        parser.exit(1, "ordinary capture manifest unavailable or invalid\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
