"""Plan or run the frozen SP2-18.1 inherited normal/race paired battery.

The plan is read-only. Execution is reserved for a separately designated exact
integration candidate and its admitted, isolated worker. It never launches a
localnet or submits a transaction. A result is a raw receipt, not acceptance.
"""

import argparse
import csv
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


REFERENCE = "5123176d1fa9237e52df2680d4e8bbcdc3ceb11a"
ORDER_SHA256 = "f15d5b41b7589c444fc2696534b504079f8387f9bd14e87e9ce51b7c0a53c55a"
ROSTER_SHA256 = "d7a1fe9be636955a929fb57c0a130b6252a7e11bff59e9c65a1bca511cc01cec"
ISOLATION_SHA256 = "9bbb1d4fd277c92b6798dc94e505d910aae9104a6515a2e50e37dfda45e3ce5b"
VM_MODULES = ("mx-chain-vm-go", "mx-chain-vm-v1_2-go",
              "mx-chain-vm-v1_3-go", "mx-chain-vm-v1_4-go")
GCFLAGS = tuple(f"-gcflags=github.com/multiversx/{module}/...=-d=checkptr=0"
                for module in VM_MODULES)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def selector(roots):
    return "^(" + "|".join(re.escape(root) for root in roots) + ")$"


def command(mode, package, roots):
    argv = ["go", "test", "-json", "-count=1", "-p", "2", "-timeout=45m"]
    if mode == "race":
        argv.extend(("-race", *GCFLAGS))
        if package == "./node":
            argv.append("-skip=^TestWaitForSignal$")
    argv.extend(("-run", selector(roots), package))
    return argv


def build_plan(roster, order, candidate, reference=REFERENCE):
    require(re.fullmatch(r"[0-9a-f]{40}", candidate or "") is not None
            and candidate != reference, "candidate pin unavailable")
    require(reference == REFERENCE, "reference pin differs")
    require(len(roster) > 0 and len({r["package"] for r in roster}) == len(roster),
            "duplicate package in inherited roster")
    by_package = {r["package"]: r for r in roster}
    require(len(order) == 2 * len(roster), "paired mode roster incomplete")
    seen = set()
    result = []
    for ordinal, entry in enumerate(order, 1):
        package, mode = entry["package"], entry["mode"]
        require(package in by_package and mode in ("normal", "race"),
                "unknown inherited package or mode")
        key = (package, mode)
        require(key not in seen, "duplicate pair")
        seen.add(key)
        roots = by_package[package]["roots"]
        require(entry["pair_order"] == str(ordinal)
                and entry["group"] == by_package[package]["group"]
                and entry["roots"] == str(len(roots))
                and entry["side_order"] == "reference then candidate"
                and entry["action"] == ("record no inherited roots on both" if not roots
                                        else "run both"), "frozen order or classification differs")
        require(hashlib.sha256(selector(roots).encode()).hexdigest()
                == entry["selector_sha256"], "selector digest differs")
        for side, pin in (("reference", reference), ("candidate", candidate)):
            result.append({"ordinal": ordinal, "mode": mode, "group": entry["group"],
                           "package": package, "roots": roots, "side": side,
                           "pin": pin, "selector_sha256": entry["selector_sha256"],
                           "argv": command(mode, package, roots),
                           "no_root": not roots})
    require(len(seen) == 2 * len(roster) and {p for p, _ in seen} == set(by_package),
            "paired mode roster incomplete")
    require([r["mode"] for r in result] == ["normal"] * (2 * len(roster))
            + ["race"] * (2 * len(roster)), "normal/race order differs")
    return result


def encode_plan(plan):
    return json.dumps({"schema": "sp218-inherited-battery-plan-v1",
                       "status": "PLANNED_ONLY", "reference": REFERENCE,
                       "candidate": plan[0]["pin"] if plan[0]["side"] == "candidate"
                       else plan[1]["pin"], "order_sha256": ORDER_SHA256,
                       "roster_sha256": ROSTER_SHA256, "commands": plan},
                      sort_keys=True, separators=(",", ":"))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(path, *args):
    # A caller's GIT_DIR/GIT_OBJECT_DIRECTORY must not redirect the preflight
    # to an unrelated store while the test runs from this checkout.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return subprocess.check_output(["git", "-C", str(path), *args],
                                   text=True, env=env).strip()


def checked_checkout(path, pin):
    require(path.is_dir() and not path.is_symlink(), "private checkout required")
    gitdir = path / ".git"
    objects = gitdir / "objects"
    require(gitdir.is_dir() and not gitdir.is_symlink(), "private Git directory required")
    require(objects.is_dir() and not objects.is_symlink()
            and objects.resolve().parent == gitdir.resolve(),
            "private object directory required")
    alternates = objects / "info" / "alternates"
    require(not alternates.exists() and not alternates.is_symlink(),
            "shared Git alternates forbidden")
    require(git(path, "rev-parse", "--absolute-git-dir") == str(gitdir.resolve()),
            "resolved Git directory differs")
    require(git(path, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD",
            "detached HEAD required")
    require(git(path, "rev-parse", "HEAD") == pin, "checkout pin differs")
    require(not git(path, "status", "--porcelain"), "checkout is not clean")
    return gitdir.resolve(), objects.resolve()


def checked_pair_checkouts(candidate_dir, candidate_pin, reference_dir):
    candidate_git, candidate_objects = checked_checkout(candidate_dir, candidate_pin)
    reference_git, reference_objects = checked_checkout(reference_dir, REFERENCE)
    require(candidate_dir.resolve() != reference_dir.resolve()
            and candidate_git != reference_git and candidate_objects != reference_objects,
            "independent checkout and object directories required")


def run(plan, candidate_dir, reference_dir, isolation, out, designated,
        candidate_work, reference_work, lock_path, go_bin):
    """Execute only after a coordinator has bound an exact candidate and slot."""
    require(designated == plan[1]["pin"], "exact candidate designation missing")
    require(sha256(isolation) == ISOLATION_SHA256, "isolation script differs")
    checked_pair_checkouts(candidate_dir, designated, reference_dir)
    require(go_bin.is_file() and subprocess.check_output(
        [str(go_bin.resolve()), "version"], text=True,
        env=dict(os.environ, GOTOOLCHAIN="local")).startswith(
            "go version go1.26.11 "), "Go toolchain differs")
    for work in (candidate_work, reference_work):
        require(work.is_dir() and all((work / name).is_dir() for name in
                                      ("tmp", "gocache", "gomodcache", "gopath")),
                "private side work/cache directories missing")
    require(candidate_work.resolve() != reference_work.resolve(),
            "side work/cache roots must be distinct")
    require(lock_path.is_file(), "heavy worker lock missing")
    require(not out.exists(), "execution output already exists")
    out.mkdir(parents=True)
    base_env = dict({key: value for key, value in os.environ.items()
                     if not key.startswith("GIT_")},
                    GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off",
                    GOMAXPROCS="4", GOFLAGS="-buildvcs=false")
    # One lock is held for the entire contiguous worker, never per side.
    with lock_path.open("rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("heavy worker lock already held") from exc
        _run_locked(plan, candidate_dir, reference_dir, isolation, out,
                    candidate_work, reference_work, base_env, go_bin.resolve())


def _run_locked(plan, candidate_dir, reference_dir, isolation, out,
                candidate_work, reference_work, base_env, go_bin):
    for item in plan:
        location = out / f'{item["ordinal"]:04d}' / item["side"]
        location.mkdir(parents=True)
        if item["no_root"]:
            (location / "result.json").write_text(json.dumps(
                {"item": item, "status": "NO_INHERITED_ROOTS", "executed": False},
                sort_keys=True) + "\n")
            continue
        checkout = reference_dir if item["side"] == "reference" else candidate_dir
        work = reference_work if item["side"] == "reference" else candidate_work
        env = dict(base_env, TMPDIR=str(work / "tmp"), GOCACHE=str(work / "gocache"),
                   GOMODCACHE=str(work / "gomodcache"), GOPATH=str(work / "gopath"))
        actual_test = [str(go_bin), *item["argv"][1:]]
        argv = ["systemd-run", "--user", "--scope", "-p", "MemoryMax=12G",
                "taskset", "-c", "24-31", "nice", "-n", "19",
                "unshare", "-Urn", "bash", str(isolation), *actual_test]
        started = time.time()
        with (location / "stdout.jsonl").open("wb") as stdout, \
                (location / "stderr.txt").open("wb") as stderr:
            code = subprocess.call(argv, cwd=checkout, env=env, stdout=stdout, stderr=stderr)
        receipt = {"item": item, "command": argv, "exit": code,
                   "start_unix": started, "end_unix": time.time(),
                   "stdout_sha256": sha256(location / "stdout.jsonl"),
                   "stderr_sha256": sha256(location / "stderr.txt")}
        (location / "result.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")
        # Historical reference race failures are retained, not erased or
        # treated as transport failures. The independent final reconciler
        # adjudicates every matched/non-matched exit and root after all pairs.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--roster", type=Path, required=True)
    parser.add_argument("--order", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--reference", default=REFERENCE)
    parser.add_argument("--plan-out", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--designated-exact-candidate")
    parser.add_argument("--candidate-checkout", type=Path)
    parser.add_argument("--reference-checkout", type=Path)
    parser.add_argument("--isolation", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--candidate-work", type=Path)
    parser.add_argument("--reference-work", type=Path)
    parser.add_argument("--heavy-lock", type=Path)
    parser.add_argument("--go-bin", type=Path)
    args = parser.parse_args()
    require(sha256(args.roster) == ROSTER_SHA256, "inherited roster differs")
    require(sha256(args.order) == ORDER_SHA256, "frozen run order differs")
    roster = json.loads(args.roster.read_text())
    with args.order.open() as stream:
        order = list(csv.DictReader(stream, delimiter="\t"))
    plan = build_plan(roster, order, args.candidate, args.reference)
    require(not args.plan_out.exists(), "plan output already exists")
    args.plan_out.write_text(encode_plan(plan) + "\n")
    if args.execute:
        require(all((args.designated_exact_candidate, args.candidate_checkout,
                     args.reference_checkout, args.isolation, args.out,
                     args.candidate_work, args.reference_work, args.heavy_lock,
                     args.go_bin)),
                "exact execution inputs incomplete")
        run(plan, args.candidate_checkout, args.reference_checkout,
            args.isolation, args.out, args.designated_exact_candidate,
            args.candidate_work, args.reference_work, args.heavy_lock, args.go_bin)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"SP2-18 inherited battery refused: {exc}")
