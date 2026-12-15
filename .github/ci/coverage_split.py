"""Run one part of the non-race DRWA coverage tests, or merge the parts (owner entry 311).

The single coverage job spent about 40 of its 43 test minutes in
./factory/processing.  That package's top-level tests are partitioned with
the race job's validated discovery (race.split_roster), so no root can be
silently dropped, and the parts are merged into one atomic profile with the
counts of identical blocks summed.  Package selection, coverage mode, test
timeout and the 90% gate are unchanged; the gate reads the merged profile.
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys

import race

PACKAGE = race.FACTORY_RACE_PACKAGE
PARTS = ("other", "fp-1", "fp-2")
# race.split_roster places the three slow roots in groups 0, 1 and 2.  These
# index sets balance the measured hosted race times (8.6 and 9.9 minutes).
FP_GROUPS = {"fp-1": (0, 3, 5, 6), "fp-2": (1, 2, 4, 7)}
BLOCK = re.compile(r"^(\S+:\d+\.\d+,\d+\.\d+) (\d+) (\d+)$")


def coverage_command(profile, extra, packages):
    return ["go", "test", "-json", "-count=1", "-timeout=45m", "-covermode=atomic",
            "-coverprofile=" + str(profile), *extra, *packages]


def assigned_roots(raw, part):
    groups = race.split_roster(raw, PACKAGE)
    if len(groups) != race.FACTORY_PARTITION_COUNT:
        raise ValueError("unexpected factory partition count")
    covered = sorted(i for indexes in FP_GROUPS.values() for i in indexes)
    if covered != list(range(len(groups))):
        raise ValueError("coverage parts do not cover every factory partition exactly once")
    return sorted(root for i in FP_GROUPS[part] for root in groups[i])


def run_part(part, packages, output):
    output.mkdir(parents=True, exist_ok=False)
    profile = output / "coverage.out"
    receipt = {"part": part, "errors": []}
    if part == "other":
        selected = [p for p in packages if p != PACKAGE]
        receipt["packages"] = selected
        command = coverage_command(profile, [], selected)
    else:
        if PACKAGE not in packages:
            raise ValueError("factory package is not in the declared roster")
        listing = subprocess.run(["go", "test", "-json", "-list=^(Test|Example|Fuzz)", PACKAGE],
                                 capture_output=True, text=True)
        (output / "discovery.jsonl").write_text(listing.stdout)
        if listing.returncode != 0 or listing.stderr.strip():
            raise ValueError("factory discovery failed")
        roots = assigned_roots(listing.stdout, part)
        receipt["packages"] = [PACKAGE]
        receipt["roots"] = roots
        command = coverage_command(profile, [race.partition_selector(roots)], [PACKAGE])
    with (output / "go-test-coverage.json").open("w") as log:
        code = subprocess.run(command, stdout=log).returncode
    if part != "other":
        raw = (output / "go-test-coverage.json").read_text()
        receipt["errors"] = race.partition_errors(raw, PACKAGE, receipt["roots"])
    receipt["exit"] = code
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return code if code else int(bool(receipt["errors"]))


def merge_profiles(texts):
    """Merge atomic profiles; identical blocks sum, NumStmt must agree."""
    blocks = {}
    order = []
    for text in texts:
        lines = text.splitlines()
        if not lines or lines[0] != "mode: atomic":
            raise ValueError("expected atomic profile")
        for line in lines[1:]:
            match = BLOCK.fullmatch(line)
            if not match:
                raise ValueError("malformed profile line")
            key, statements, count = match.group(1), int(match.group(2)), int(match.group(3))
            if key in blocks:
                if blocks[key][0] != statements:
                    raise ValueError("inconsistent NumStmt for " + key)
                blocks[key][1] += count
            else:
                blocks[key] = [statements, count]
                order.append(key)
    return "mode: atomic\n" + "".join(f"{key} {blocks[key][0]} {blocks[key][1]}\n" for key in order)


def merge(parts_dir, packages, output_profile, output_tests):
    errors = []
    texts = []
    with open(output_tests, "w") as tests:
        for part in PARTS:
            folder = parts_dir / part
            try:
                receipt = json.loads((folder / "receipt.json").read_text())
                if receipt.get("part") != part:
                    raise ValueError("receipt names another part")
                if receipt.get("exit") != 0 or receipt.get("errors"):
                    errors.append(f"{part}: exit {receipt.get('exit')} errors {receipt.get('errors')}")
                tests.write((folder / "go-test-coverage.json").read_text())
                texts.append((folder / "coverage.out").read_text())
            except (OSError, ValueError) as error:
                errors.append(f"{part}: {error}")
    if texts:
        merged = merge_profiles(texts)
        pathlib.Path(output_profile).write_text(merged)
        present = {line.rsplit(":", 1)[0].rsplit("/", 1)[0] for line in merged.splitlines()[1:]}
        expected = {race.MODULE + p[2:] for p in packages}
        if not present <= expected:
            errors.append("merged profile has packages outside the roster")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--part", choices=PARTS, required=True)
    run.add_argument("--output", required=True)
    run.add_argument("packages", nargs="+")
    join = sub.add_parser("merge")
    join.add_argument("--parts", required=True)
    join.add_argument("--profile", required=True)
    join.add_argument("--tests", required=True)
    join.add_argument("packages", nargs="+")
    args = parser.parse_args()
    if len(set(args.packages)) != len(args.packages) or any(not p.startswith("./") for p in args.packages):
        parser.error("unique ./ package paths required")
    if args.command == "run":
        return run_part(args.part, args.packages, pathlib.Path(args.output))
    errors = merge(pathlib.Path(args.parts), args.packages, args.profile, args.tests)
    for error in errors:
        print("coverage split: " + error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
