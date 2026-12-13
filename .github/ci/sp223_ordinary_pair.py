"""Compare the outcomes of the same ordinary Go tests on two native trees."""

import argparse
from collections import Counter
import json
from pathlib import Path


OBSERVATION_MARKERS = ("SP223_ORDINARY_CACHE", "SP223_ORDINARY_FOOTPRINT",
                       "SP223_ORDINARY_CROSS_FOOTPRINT", "ordinary roster:")


def _outcomes(stream: str) -> tuple[dict[str, int], str, list[tuple[str, str]]]:
    started = Counter()
    finished = Counter()
    outstanding = Counter()
    packages = set()
    package_results = []
    package_starts = 0
    observations = []
    for line in stream.splitlines():
        event = json.loads(line)
        package = event.get("Package")
        if not package:
            raise ValueError("event without package")
        packages.add(package)
        action = event.get("Action")
        test = event.get("Test")
        output = event.get("Output", "")
        if "DATA RACE" in output:
            raise ValueError("race report")
        if action == "output":
            for marker in OBSERVATION_MARKERS:
                position = output.find(marker)
                if position >= 0:
                    observations.append((test or "", output[position:].strip()))
                    break
        if test is None:
            if action == "start":
                package_starts += 1
            if action in ("pass", "fail", "skip"):
                package_results.append(action)
            continue
        if action == "run":
            started[test] += 1
            outstanding[test] += 1
        elif action in ("pass", "fail", "skip"):
            if not outstanding[test]:
                raise ValueError("test result without one run")
            outstanding[test] -= 1
            finished[(test, action)] += 1
    if (len(packages) != 1 or package_starts != 1 or not started or
            any(outstanding.values()) or
            any(started[test] != sum(finished[(test, action)] for action in ("pass", "fail", "skip"))
                for test in started)):
        raise ValueError("incomplete ordinary test stream")
    if package_results != ["pass"] or any(action != "pass" for _, action in finished):
        raise ValueError("ordinary test failure or skip")
    return dict(started), next(iter(packages)), observations


def compare_streams(candidate: str, upstream: str) -> tuple[int, int]:
    candidate_results, candidate_package, candidate_observations = _outcomes(candidate)
    upstream_results, upstream_package, upstream_observations = _outcomes(upstream)
    if (candidate_package != upstream_package or candidate_results != upstream_results or
            candidate_observations != upstream_observations):
        raise ValueError("ordinary test outcome or roster mismatch")
    roots = sum("/" not in name for name in candidate_results)
    subtests = len(candidate_results) - roots
    return roots, subtests


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--roots", type=int, required=True)
    args = parser.parse_args()
    roots, subtests = compare_streams(args.candidate.read_text(), args.upstream.read_text())
    if roots != args.roots:
        raise ValueError(f"expected {args.roots} roots, observed {roots}")
    print(json.dumps({"roots": roots, "subtests": subtests}, sort_keys=True))


if __name__ == "__main__":
    main()
