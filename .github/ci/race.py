"""Keep scoped race evidence; narrowly classify documented inherited test failures."""
import argparse
from collections import Counter
import json
import pathlib
import re
import subprocess
import sys
import time

MODULE = "github.com/multiversx/mx-chain-go/"
# Only the four owner-approved VM module trees receive the compatibility flags.
VM_MODULES = ("mx-chain-vm-go", "mx-chain-vm-v1_2-go",
              "mx-chain-vm-v1_3-go", "mx-chain-vm-v1_4-go")
VM_FLAGS = tuple("-gcflags=github.com/multiversx/" + name + "/...=-d=checkptr=0"
                 for name in VM_MODULES)
LARGE_RACE_PACKAGE = "./process/drwa"
FACTORY_RACE_PACKAGE = "./factory/processing"
SPLIT_PACKAGES = (LARGE_RACE_PACKAGE, FACTORY_RACE_PACKAGE)
# Round-34 hosted race: these roots each consumed about five minutes.
# Separate them; distribute every other discovered root deterministically.
FACTORY_SLOW_ROOTS = (
    "TestQualLanetCovBlockProcessorConstructionFaults",
    "TestQualSP268ProtectedOriginalRouteOnTheFactoryShard",
    "TestQualSP268ProtectedHolderDecisionOriginalOnTheFactoryShard",
)
FACTORY_PARTITION_COUNT = 8
TXS_FEE = "./integrationTests/vm/txsFee"
TXS_MIGRATION = "TestMigrateDataTrieBuiltInFunc"
TXS_MIGRATION_LEAVES = {
    TXS_MIGRATION + "/deterministic_trie",
    TXS_MIGRATION + "/random_trie_-_all_leaves_are_migrated_in_multiple_transactions",
}


# Owner disposition 2026-11-26: exactly these inherited stateTrie harness
# failures, not a successful race result. All raw JSON and stderr stay intact.
STATE_TRIE = "./integrationTests/state/stateTrie"
MIGRATION = "TestMigrateDataTrieBuiltinFunc"
STATE_TRIE_LEAVES = {
    "TestRollbackBlockAndCheckThatPruningIsCancelledOnAccountsTrie",
    "TestRollbackBlockWithSameRootHashAsPreviousAndCheckThatPruningIsNotDone",
    "TestTriePruningWhenBlockIsFinal", "TestStatePruningIsNotBuffered",
    "TestStatePruningIsNotBufferedOnConsecutiveBlocks", "TestSnapshotOnEpochChange",
    "TestContinuouslyAccountCodeChanges", "TestAccountRemoval",
    *(MIGRATION + "/migrate_shard_" + shard + "_" + account + "_account"
      for shard in ("0", "1") for account in ("system", "user")),
}
RACE_REPORT = re.compile(r"^==================\nWARNING: DATA RACE\n(.*?)^==================\n", re.M | re.S)
ACCESS = re.compile(r"^(Previous )?(Read|Write|read|write) at 0x[0-9a-f]+ by goroutine \d+:\n"
                    r"  ([^\n]+)\n      ([^\n]+):([0-9]+) \+0x[0-9a-f]+$", re.M)
ACCESS_HEADER = re.compile(r"^(?:Previous )?(?:Read|Write|read|write) at .* by goroutine \d+:$", re.M)
RACE_NOTICE = re.compile(r"^\s*testing\.go:\d+: race detected during execution of test\s*$", re.M)
OTHER_FAILURE = re.compile(r"^\s*(?:panic:|fatal error:|Error Trace:|Error:|Error Message:)|"
                           r"\[build failed\]|test timed out|signal: killed", re.M)
TEST_DIAGNOSTIC = re.compile(r"^\s+\S+\.go:\d+:.*$", re.M)
FAIL_LABEL = re.compile(r"^\s*--- FAIL: (\S+) \([^\n]*\)\s*$", re.M)


def inherited_state_trie(stream):
    """Return failed leaves only for complete, attributed harness diagnostics.

    Go test JSON cannot distinguish silent extra Fail calls in the same test;
    this is a classification of the emitted evidence, not passing race credit.
    """
    failures = [e["Test"] for e in stream if e["Action"] == "fail" and e.get("Test")]
    if not failures or len(failures) != len(set(failures)):
        return None
    failed = set(failures)
    leaves = failed - {MIGRATION}
    if not leaves or not leaves <= STATE_TRIE_LEAVES:
        return None
    if (MIGRATION in failed) != any(t.startswith(MIGRATION + "/") for t in leaves):
        return None
    texts = {}
    for e in stream:
        if e.get("Action") == "output":
            texts.setdefault(e.get("Test"), []).append(e.get("Output", ""))
        if e.get("Test") in failed and e.get("Action") in ("pass", "skip"):
            return None
    observed = set()
    for test, parts in texts.items():
        text = "".join(parts)
        reports = list(RACE_REPORT.finditer(text))
        if reports:
            if test not in leaves:
                return None
            for report in reports:
                accesses = ACCESS.findall(report[1])
                if len(accesses) != 2 or len(ACCESS_HEADER.findall(report[1])) != 2:
                    return None
                if [a[0] for a in accesses] != ["", "Previous "]:
                    return None
                expected = {
                    ("write", MODULE + "integrationTests.UpdateRound()", "2738"): "integrationTests/testInitializer.go",
                    ("read", MODULE + "integrationTests/mock.(*RoundHandlerMock).Index()", "30"): "integrationTests/mock/roundHandlerMock.go",
                }
                signature = {(kind.lower(), frame, line): path for _, kind, frame, path, line in accesses}
                if signature.keys() != expected.keys() or any(
                        signature[k] != suffix and not signature[k].endswith("/" + suffix)
                        for k, suffix in expected.items()):
                    return None
            observed.add(test)
        residual = RACE_REPORT.sub("", text)
        if "WARNING: DATA RACE" in residual or OTHER_FAILURE.search(residual):
            return None
        notices = RACE_NOTICE.findall(residual)
        if len(notices) != int(test in leaves):
            return None
        residual = RACE_NOTICE.sub("", residual)
        if "race detected during execution" in residual:
            return None
        if test in failed and TEST_DIAGNOSTIC.search(residual):
            return None
        labels = FAIL_LABEL.findall(residual)
        if any(label != test or label not in failed for label in labels):
            return None
        if len(labels) != int(test in failed) or "--- FAIL:" in FAIL_LABEL.sub("", residual):
            return None
    if observed != leaves or not failed <= texts.keys():
        return None
    return sorted(leaves)


def inherited_txs_fee(stream):
    """Classify only the retained upstream test-harness race, never other failures."""
    failures = [e["Test"] for e in stream if e["Action"] == "fail" and e.get("Test")]
    failed = set(failures)
    leaves = failed - {TXS_MIGRATION}
    if (len(failures) != len(failed) or TXS_MIGRATION not in failed
            or not leaves or not leaves <= TXS_MIGRATION_LEAVES):
        return None
    texts = {}
    for event in stream:
        if event.get("Test") in failed and event["Action"] in ("pass", "skip"):
            return None
        if event["Action"] == "output":
            texts.setdefault(event.get("Test"), []).append(event.get("Output", ""))
    reports_seen = 0
    for test, parts in texts.items():
        text = "".join(parts)
        for report in RACE_REPORT.finditer(text):
            if test not in leaves:
                return None
            accesses = ACCESS.findall(report[1])
            if (len(accesses) != 2 or len(ACCESS_HEADER.findall(report[1])) != 2
                    or [a[0] for a in accesses] != ["", "Previous "]):
                return None
            mock = MODULE + "integrationTests/mock.(*GasScheduleNotifierMock).RegisterNotifyHandler()"
            suffix = "integrationTests/mock/gasScheduleNotifierMock.go"
            # The reviewed inherited mock append can also have runtime.growslice
            # as one top frame. Require at least one exact mock frame in every report.
            valid = [(frame == mock and line == "23" and
                      (path == suffix or path.endswith("/" + suffix)))
                     for _, _, frame, path, line in accesses]
            if not any(valid) or any(not ok and not (frame == "runtime.growslice()" and
                    path.endswith("/runtime/slice.go") and line == "178")
                    for ok, (_, _, frame, path, line) in zip(valid, accesses)):
                return None
            reports_seen += 1
        residual = RACE_REPORT.sub("", text)
        if "WARNING: DATA RACE" in residual or OTHER_FAILURE.search(residual):
            return None
        if len(RACE_NOTICE.findall(residual)) != int(test in leaves):
            return None
        residual = RACE_NOTICE.sub("", residual)
        if "race detected during execution" in residual:
            return None
        if test in failed and TEST_DIAGNOSTIC.search(residual):
            return None
        labels = FAIL_LABEL.findall(residual)
        if (len(labels) != int(test in failed) or any(label != test for label in labels)
                or "--- FAIL:" in FAIL_LABEL.sub("", residual)):
            return None
    if not reports_seen or not failed <= texts.keys():
        return None
    return sorted(leaves)


def classify(raw, stderr, exit_code, packages):
    expected = {MODULE + p[2:] for p in packages}
    events = {p: [] for p in expected}
    errors = []
    for line in raw.splitlines():
        try:
            event = json.loads(line)
            package = event["Package"]
            if package not in events or not isinstance(event.get("Action"), str):
                raise ValueError("unexpected package/action")
            events[package].append(event)
        except (ValueError, KeyError, TypeError):
            errors.append("malformed or unexpected go test JSON")
    inherited = []
    inherited_txs = []
    failed = []
    # Compiler, runtime, test2json or invocation diagnostics must never be waived.
    if stderr.strip():
        errors.append("scoped race stderr is not empty")
    for package, stream in events.items():
        terminal = [e["Action"] for e in stream
                    if not e.get("Test") and e["Action"] in ("pass", "fail", "skip")]
        text = "".join(e.get("Output", "") for e in stream)
        if len(terminal) != 1:
            errors.append(package + ": missing/duplicate package terminal")
            continue
        if terminal[0] != "fail":
            # A passing/skipped package cannot carry a contradictory failure.
            if any(e["Action"] == "fail" for e in stream) or re.search(
                    r"WARNING: DATA RACE|race detected during execution|^--- FAIL:|^fatal error:|^panic:", text, re.M):
                errors.append(package + ": contradictory failure output")
            continue
        failed.append(package)
        relative = "./" + package[len(MODULE):]
        if relative == STATE_TRIE:
            leaves = inherited_state_trie(stream)
            if leaves is not None:
                inherited.append({"package": package, "failed_tests": leaves})
                continue
            errors.append(package + ": default race failure outside approved inherited stateTrie evidence")
            continue
        if relative == TXS_FEE:
            leaves = inherited_txs_fee(stream)
            if leaves is not None:
                inherited_txs.append({"package": package, "failed_tests": leaves})
                continue
        errors.append(package + ": race failure outside approved inherited evidence")
    if exit_code not in (0, 1) or bool(failed) != (exit_code == 1):
        errors.append("scoped race exit/terminal mismatch")
    return {"scoped_exit": exit_code,
            "known_inherited_statetrie_failures": inherited,
            "known_inherited_txs_fee_failures": inherited_txs, "errors": errors}


def race_base(flags=()):
    return ["go", "test", "-race", "-json", "-count=1", "-timeout=30m", *VM_FLAGS, *flags]


def race_commands(packages, flags):
    base = race_base(flags)
    if "./node" not in packages:
        return [base + packages]
    other = [p for p in packages if p != "./node"]
    commands = [base + other] if other else []
    # Owner-authorized known upstream test defect: skip only this test in node
    # race runs. The normal coverage run retains TestWaitForSignal unchanged.
    commands.append(base + ["-skip=^TestWaitForSignal$", "./node"])
    return commands


def execute(commands, output, stem):
    started = time.monotonic()
    runs = []
    with (output / (stem + ".jsonl")).open("wb") as out, (output / (stem + ".stderr")).open("wb") as err:
        for argv in commands:
            begin = time.monotonic()
            result = subprocess.run(argv, stdout=out, stderr=err)
            runs.append({"argv": argv, "exit": result.returncode, "seconds": time.monotonic() - begin})
    exit_code = next((r["exit"] for r in runs if r["exit"] not in (0, 1)),
                     int(any(r["exit"] for r in runs)))
    return {"commands": runs, "exit": exit_code, "seconds": time.monotonic() - started}


def split_roster(raw, package):
    """Validate a race-build Go -list receipt; never silently drop a root."""
    name = MODULE + package[2:]
    roots = []
    actions = []
    summaries = 0
    for line in raw.splitlines():
        event = json.loads(line)
        if event.get("Package") != name or event.get("Test"):
            raise ValueError("invalid split discovery package or test event")
        action = event.get("Action")
        if action == "output":
            if actions != ["start"]:
                raise ValueError("split discovery output outside package run")
            for item in event["Output"].splitlines():
                if re.fullmatch(r"(?:Test|Example|Fuzz)\w*", item):
                    if summaries:
                        raise ValueError("split discovery root after summary")
                    roots.append(item)
                elif re.fullmatch(r"ok\s+" + re.escape(name) + r"\s+[0-9.]+s", item):
                    summaries += 1
                else:
                    raise ValueError("unexpected split discovery output")
        elif action in ("start", "pass"):
            actions.append(action)
        else:
            raise ValueError("unexpected split discovery action")
    if actions != ["start", "pass"] or summaries != 1 or len(roots) < 2 or len(roots) != len(set(roots)):
        raise ValueError("incomplete or duplicate split discovery roster")
    ordered = sorted(roots)
    if package != FACTORY_RACE_PACKAGE:
        return [ordered[::2], ordered[1::2]]
    groups = [[] for _ in range(min(FACTORY_PARTITION_COUNT, len(ordered)))]
    slow = [root for root in FACTORY_SLOW_ROOTS if root in roots]
    for i, root in enumerate(slow):
        groups[i].append(root)
    remaining = [root for root in ordered if root not in slow]
    # Begin with the unweighted groups, then distribute the remaining roots.
    for i, root in enumerate(remaining, len(slow)):
        groups[i % len(groups)].append(root)
    if Counter(root for group in groups for root in group) != Counter(roots) or not all(groups):
        raise ValueError("incomplete or duplicate factory race partition")
    return [sorted(group) for group in groups]


def partition_selector(roots):
    # A slash-free, anchored top-level selector keeps all descendants of
    # every listed root, including example and fuzz-seed roots.
    return "-run=^(" + "|".join(re.escape(name) for name in roots) + ")$"


def partition_errors(raw, package, roots):
    """Every discovered root runs and terminates exactly once, only here."""
    expected = set(roots)
    started = Counter()
    terminal = Counter()
    errors = []
    for line in raw.splitlines():
        try:
            e = json.loads(line)
            test = e.get("Test")
            if not test:
                continue
            if e.get("Package") != MODULE + package[2:] or test.split("/", 1)[0] not in expected:
                errors.append("unselected test event in race partition")
                continue
            if e.get("Action") == "run":
                started[test] += 1
            elif e.get("Action") in ("pass", "fail", "skip"):
                terminal[test] += 1
        except (ValueError, KeyError, TypeError, AttributeError):
            errors.append("invalid race partition event")
    want = Counter(dict.fromkeys(roots, 1))
    if (Counter({k: v for k, v in started.items() if "/" not in k}) != want
            or Counter({k: v for k, v in terminal.items() if "/" not in k}) != want):
        errors.append("race partition missing, duplicate, or unexpected root run/terminal")
    if started != terminal or any(v != 1 for v in started.values()):
        errors.append("race partition missing or duplicate test lifecycle event")
    return errors


def partitioned_race(packages, output):
    """Serial sub-invocations preserve the two-job package roster and timeout.

    Discovery uses the same race-build flags; no test is shortened or
    skipped. On discovery failure we retain the original complete package
    invocation and fail the job, rather than accepting a guessed selection.
    """
    selected = [p for p in SPLIT_PACKAGES if p in packages]
    receipts = {}
    groups = []
    for package in selected:
        suffix = "" if package == LARGE_RACE_PACKAGE else "-factory-processing"
        discovery_stem = "split-roster" + suffix
        discovery = execute([race_base() + ["-list=^(Test|Example|Fuzz)", package]],
                            output, discovery_stem)
        raw = (output / (discovery_stem + ".jsonl")).read_text()
        stderr = (output / (discovery_stem + ".stderr")).read_text()
        receipts[package] = {"package": package, "discovery": discovery,
                             "status": "partitioned", "partitions": []}
        try:
            if discovery["exit"] != 0 or stderr.strip():
                raise ValueError("split discovery failed")
            partitions = split_roster(raw, package)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            scoped = execute(race_commands(packages, []), output, "scoped-race")
            policy = classify((output / "scoped-race.jsonl").read_text(),
                              (output / "scoped-race.stderr").read_text(), scoped["exit"], packages)
            policy["errors"].append("race split discovery rejected: " + str(error))
            receipts[package]["status"] = "rejected_unsplit_fallback"
            return scoped, policy, receipts[package]
        for i, roots in enumerate(partitions, 1):
            groups.append(("scoped-split" + suffix + "-" + str(i), [package],
                           [race_base() + [partition_selector(roots), package]], roots))
    others = [p for p in packages if p not in selected]
    if others:
        groups.insert(0, ("scoped-other", others, race_commands(others, []), None))
    started = time.monotonic()
    runs = []
    policy = {"known_inherited_statetrie_failures": [],
              "known_inherited_txs_fee_failures": [], "errors": []}
    with (output / "scoped-race.jsonl").open("wb") as combined, \
            (output / "scoped-race.stderr").open("wb") as combined_err:
        for stem, group_packages, commands, roots in groups:
            result = execute(commands, output, stem)
            raw = (output / (stem + ".jsonl")).read_bytes()
            err = (output / (stem + ".stderr")).read_bytes()
            combined.write(raw)
            combined_err.write(err)
            check = classify(raw.decode(), err.decode(), result["exit"], group_packages)
            if roots is not None:
                package = group_packages[0]
                check["errors"].extend(partition_errors(raw.decode(), package, roots))
                receipts[package]["partitions"].append(
                    {"stem": stem, "roots": roots, "exit": result["exit"],
                     "seconds": result["seconds"], "errors": check["errors"]})
            for key in policy:
                policy[key].extend(check[key])
            runs.extend(result["commands"])
    code = next((r["exit"] for r in runs if r["exit"] not in (0, 1)),
                int(any(r["exit"] for r in runs)))
    scoped = {"commands": runs, "exit": code, "seconds": time.monotonic() - started}
    policy["scoped_exit"] = code
    receipt = (receipts[selected[0]] if len(selected) == 1 else
               {"status": "partitioned", "packages": list(receipts.values())})
    return scoped, policy, receipt



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--smoke", action="store_true", help="compile only; run no tests")
    parser.add_argument("packages", nargs="+")
    args = parser.parse_args()
    if len(set(args.packages)) != len(args.packages) or any(not p.startswith("./") for p in args.packages):
        parser.error("unique ./ package paths required")
    output = pathlib.Path(args.output)
    output.mkdir(parents=True, exist_ok=False)
    flags = ["-run=^$"] if args.smoke else []
    partitioned = None
    if any(p in args.packages for p in SPLIT_PACKAGES) and not args.smoke:
        scoped, policy, partitioned = partitioned_race(args.packages, output)
    else:
        scoped = execute(race_commands(args.packages, flags), output, "scoped-race")
        policy = classify((output / "scoped-race.jsonl").read_text(),
                          (output / "scoped-race.stderr").read_text(), scoped["exit"], args.packages)
    summary = {"scoped_race": scoped, "classification": policy,
               "vm_module_gcflags": list(VM_FLAGS),
               "race_only_skips": [{"package": "./node", "test": "^TestWaitForSignal$",
                                    "reason": "owner-authorized known upstream test defect; normal coverage retains test"}]
                                  if "./node" in args.packages else [],
               "scope": "four VM module compatibility flags only; inherited test failures are report-only, not clean race credit"}
    if partitioned is not None:
        summary["partitioned_race"] = partitioned
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return int(bool(policy["errors"]))


if __name__ == "__main__":
    sys.exit(main())
