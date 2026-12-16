"""Pair upstream and DRWA-disabled ordinary VM observations in process.

The upstream checkout is read-only: Go's overlay adds the same portable
test files and their native detached-read helper without writing source there.
The portable guardian, metadata, same-shard, cross-shard, relay, nonce and
async components are not the installed SP2-13 runtime pair or the full
18.3-18.8 corpus required by Architecture 13.2.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# The candidate is an exact clean arm. Importing our verifier must not create
# an untracked bytecode file before that preflight runs.
sys.dont_write_bytecode = True

import sp218_ordinary_package as row


PORTABLE_TESTS = (
    "qual_base_sp218_ordinary_guardian_lifecycle_test.go",
    "qual_base_sp218_ordinary_distributed_metadata_test.go",
    "qual_r22_sp251_detached_native_readback_test.go",
    "qual_r38_sp218_ordinary_native_observation_test.go",
    "qual_r38_sp218_ordinary_nonce_observation_test.go",
    "qual_r38_sp218_ordinary_relay_cross_shard_observation_test.go",
    "qual_r38_sp218_ordinary_async_observation_test.go",
)
SOURCE_PINS = {
    PORTABLE_TESTS[0]: "322fc7a16e100d7d78ea600ec6f55a83f1be969ebfc8c4c6627cf13cbedb2445",
    PORTABLE_TESTS[1]: "dea6ac0985e29b693c0dc7776a5475594730e4c10021db00b96d1475c627a05f",
    PORTABLE_TESTS[2]: "dfef38e5842fce488868cb1926733cac82cf41460b75cff9513e22a6e5e0d6ff",
    PORTABLE_TESTS[3]: "95f79137d2248cff68133c322e8bff5434f8adacab585c1a433448d5e808577a",
    PORTABLE_TESTS[4]: "2e53f536747ab898bad8d395b1c6e6c9cc71bb86a4f6ce49d49f4066353670a6",
    PORTABLE_TESTS[5]: "68b171cf4177df09149c54a58d77e861b1b9662316ba7b20b1fee91ead2af72a",
    PORTABLE_TESTS[6]: "aeccad527431ad106b4e935a5484283a5956bf465f1f4249adaa525e2b9be5b9",
}
EXPORTS = {
    "guardian.json": "BASE_SP218_ORDINARY_GUARDIAN_OBSERVATION",
    "metadata.json": "BASE_SP218_METADATA_OBSERVATION",
    "metadata-cross.json": "BASE_SP218_METADATA_CROSS_OBSERVATION",
    "native.json": "R38_ORDINARY_OBSERVATION_FILE",
    "nonce.json": "R38_ORDINARY_NONCE_OBSERVATION_FILE",
    "relay-cross.json": "R38_SP218_RELAY_CROSS_OBSERVATION",
    "async.json": "R38_SP218_ASYNC_OBSERVATION",
}
OUTPUTS = tuple(EXPORTS)
SELECTED = (
    "TestQualBaseSP218OrdinaryGuardianLifecycle_MarkedRegulatedBExcluded",
    "TestQualBaseSP218OrdinaryDistributedMetadataRoleControl_MarkedRegulatedBExcluded",
    "TestQualBaseSP218OrdinaryCrossShardMetadata_MarkedRegulatedBExcluded",
    "TestQualR38SP218OrdinaryNativeObservation",
    "TestQualR38SP218OrdinaryNonceObservation",
    "TestQualR38SP218OrdinaryRelayCrossShardObservation",
    "TestQualR38SP218OrdinaryAsyncObservation",
)
ROOT = Path("integrationTests/vm/txsFee")
FLAGS = ("-gcflags=github.com/multiversx/mx-chain-vm-go/...=-d=checkptr=0",
         "-gcflags=github.com/multiversx/mx-chain-vm-v1_2-go/...=-d=checkptr=0",
         "-gcflags=github.com/multiversx/mx-chain-vm-v1_3-go/...=-d=checkptr=0",
         "-gcflags=github.com/multiversx/mx-chain-vm-v1_4-go/...=-d=checkptr=0")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_sources(candidate, pins=SOURCE_PINS):
    if set(pins) != set(PORTABLE_TESTS):
        raise ValueError("portable source roster differs")
    for name in PORTABLE_TESTS:
        path = candidate / ROOT / name
        if path.is_symlink() or not path.is_file() or digest(path) != pins[name]:
            raise ValueError("portable source pin differs")


def overlay(candidate, reference):
    candidate, reference = candidate.resolve(strict=True), reference.resolve(strict=True)
    result = {}
    for name in PORTABLE_TESTS:
        source, target = candidate / ROOT / name, reference / ROOT / name
        if source.is_symlink() or not source.is_file() or target.exists() or target.is_symlink():
            raise ValueError("portable overlay source or reference target differs")
        result[str(target)] = str(source)
    return {"Replace": result}


def require_outputs(work):
    found = {}
    for name in OUTPUTS:
        path = work / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError("missing ordinary reference output")
        found[name] = (path.read_bytes(), digest(path))
    return found


def require_equal_outputs(reference, candidate):
    if set(reference) != set(OUTPUTS) or set(candidate) != set(OUTPUTS):
        raise ValueError("ordinary component output roster differs")
    for name in OUTPUTS:
        if reference[name][0] != candidate[name][0]:
            raise ValueError("ordinary component bytes differ from upstream: " + name)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def require_clean(root, side):
    if git(root, "status", "--porcelain"):
        raise ValueError(side + " has untracked or modified files")


def verify_roots(candidate, reference, expected_candidate):
    if not re.fullmatch(r"[0-9a-f]{40}", expected_candidate):
        raise ValueError("exact candidate commit required")
    if git(candidate, "rev-parse", "HEAD") != expected_candidate:
        raise ValueError("candidate commit differs")
    require_clean(candidate, "candidate")
    if git(reference, "rev-parse", "HEAD") != row.REFERENCE_COMMIT or \
            git(reference, "rev-parse", "HEAD^{tree}") != row.REFERENCE_TREE:
        raise ValueError("pinned upstream reference differs")
    require_clean(reference, "upstream reference")
    for name, expected in row.REFERENCE_LOCKS.items():
        if digest(reference / name) != expected:
            raise ValueError("pinned upstream module lock differs")
    require_sources(candidate)


def env_for(work):
    env = os.environ.copy()
    env["GOMAXPROCS"] = "4"
    for prefix in ("BASE_SP218_ORDINARY_GUARDIAN", "BASE_SP218_METADATA", "BASE_SP218_METADATA_CROSS"):
        env.pop(prefix + "_REFERENCE", None)
    for name, variable in EXPORTS.items():
        env[variable] = str(work / name)
    return env


def run(slot, go, root, env, work, side, race=False, overlay_path=None):
    command = [str(slot), str(go), "test", "-count=1", "-p", "1", "-timeout=20m"]
    if race:
        command.extend(("-race", *FLAGS))
    if overlay_path:
        command.append("-overlay=" + str(overlay_path))
    command.extend(("-run", "^(" + "|".join(SELECTED) + ")$", "./integrationTests/vm/txsFee"))
    with (work / (side + ".log")).open("xb") as log:
        result = subprocess.run(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise ValueError(side + " ordinary component run failed")


def pair(candidate, reference, work, go, slot, expected_candidate, race=False):
    candidate, reference = candidate.resolve(strict=True), reference.resolve(strict=True)
    verify_roots(candidate, reference, expected_candidate)
    work.mkdir(mode=0o700)
    reference_outputs, candidate_outputs = work / "reference", work / "candidate"
    reference_outputs.mkdir(mode=0o700)
    candidate_outputs.mkdir(mode=0o700)
    overlay_path = work / "overlay.json"
    overlay_path.write_text(json.dumps(overlay(candidate, reference), sort_keys=True) + "\n")
    run(slot, go, reference, env_for(reference_outputs), work, "reference", race, overlay_path)
    observed = require_outputs(reference_outputs)
    run(slot, go, candidate, env_for(candidate_outputs), work, "candidate", race)
    actual = require_outputs(candidate_outputs)
    require_equal_outputs(observed, actual)
    return {"candidate": expected_candidate, "reference": row.REFERENCE_COMMIT,
            "mode": "race" if race else "normal",
            "source_sha256": SOURCE_PINS, "outputs": {name: observed[name][1] for name in OUTPUTS},
            "scope": "seven in-process ordinary component projections; not installed SP2-18 pair"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "reference", "work", "go", "slot"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--race", action="store_true")
    args = parser.parse_args()
    if not args.go.is_absolute() or not args.go.is_file() or not args.slot.is_absolute() or not args.slot.is_file():
        parser.error("exact Go and slot executable paths required")
    try:
        result = pair(args.candidate, args.reference, args.work, args.go, args.slot,
                      args.candidate_commit, args.race)
    except (OSError, ValueError, subprocess.CalledProcessError):
        parser.exit(1, "SP2-18 in-process ordinary pair unavailable or different\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
