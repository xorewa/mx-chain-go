#!/usr/bin/env python3
"""Whole-package and owner entry 175 scoped statement coverage, report only."""
import argparse
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import zlib

HERE = Path(__file__).resolve().parent
ROSTER = HERE / "roster.json"
NODE = "github.com/multiversx/mx-chain-go"
COMMON = "github.com/multiversx/mx-chain-vm-common-go"
HELPER = "./.github/coverage/ordinary/standard-token/figure"
SCOPED_EXCLUSIONS = (
    "staking.go", "stakingWaitingList.go", "stakingSaveLoad.go",
    "validator.go", "validatorSaveLoad.go", "delegation.go",
    "delegationManager.go", "governance.go",
)
SCOPED_EXCLUDED_NODE_FILES = tuple(
    "vm/systemSmartContracts/" + name for name in SCOPED_EXCLUSIONS)


def excluded(module, filename):
    return filename.endswith(".pb.go") or (
        module == NODE and filename in SCOPED_EXCLUDED_NODE_FILES)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def roster():
    data = json.loads(ROSTER.read_text())
    for group, mod, length in (("node", NODE, 35), ("common", COMMON, 5)):
        packages = data[group]
        if len(packages) != length or len(set(packages)) != length or any(
                not (p == mod or p.startswith(mod + "/")) for p in packages):
            raise ValueError(f"unexpected {group} roster")
    return {group: data[group] for group in ("node", "common")}


def profile_packages(profile):
    with profile.open() as stream:
        if stream.readline().strip() != "mode: atomic":
            raise ValueError("expected atomic profile")
        return {line.rsplit(":", 1)[0].rsplit("/", 1)[0] for line in stream}


def primary_profile(directory, subject):
    receipt = json.loads((directory / "input.json").read_text())
    profile = directory / "coverage-input.cover"
    if (not re.fullmatch(r"[0-9a-f]{40}", subject)
            or receipt.get("subject") != subject
            or receipt["status"] != "bound" or receipt["profile_before"] != "absent"
            or receipt["primary_outcome"] != "success" or profile.is_symlink()
            or digest(profile) != receipt["profile_sha256"]):
        raise ValueError("primary coverage input is not current and bound")
    return profile


def run_tests(packages, out, name, coverpkg=None):
    profile = out / (name + ".cover")
    cmd = ["go"]
    cmd += ["test", "-json", "-count=1", "-timeout=45m", "-cover",
            "-covermode=atomic", f"-coverprofile={profile}"]
    if coverpkg is not None:
        cmd.append("-coverpkg=" + coverpkg)
    cmd += packages
    with (out / (name + ".tests.json")).open("w") as log:
        subprocess.run(cmd, stdout=log, check=True)
    return profile


def node_profiles_for_measurement(directory, subject, packages, out):
    """Use a bound primary, or independently run the entire approved Node roster.

    A failed primary remains failed. Never read its profile, and never treat
    stale, absent, skipped or malformed primary provenance as a fallback.
    """
    receipt = json.loads((directory / "input.json").read_text())
    failed_primary = (
        re.fullmatch(r"[0-9a-f]{40}", subject)
        and receipt.get("subject") == subject
        and receipt.get("profile_before") == "absent"
        and receipt.get("primary_outcome") == "failure"
        and receipt.get("status") == "unavailable"
        and receipt.get("reason") == "primary_not_successful"
        and "profile_sha256" in receipt and receipt["profile_sha256"] is None
    )
    if failed_primary:
        primary = directory / "coverage-input.cover"
        if primary.exists() or primary.is_symlink():
            raise ValueError("failed primary unexpectedly has a bound profile")
        current = run_tests(packages, out, "node-independent")
        if profile_packages(current) != set(packages):
            raise ValueError("independent Node profile does not match complete roster")
        return [current], [], "independent_full_roster"

    primary = primary_profile(directory, subject)
    profiles = [primary]
    missing = [p for p in packages if p not in profile_packages(primary)]
    for i, package in enumerate(missing):
        profiles.append(run_tests([package], out, f"node-supplement-{i}", coverpkg=package))
    return profiles, missing, "bound_primary"


def selected_common():
    info = json.loads(subprocess.check_output(["go", "list", "-m", "-json", COMMON]))
    selected = info.get("Replace", info)
    if not selected.get("Version") or not selected.get("Dir"):
        raise ValueError("Common is not a resolved versioned module")
    return Path(selected["Dir"]), {
        "module": COMMON, "selected_path": selected["Path"],
        "selected_version": selected["Version"], "sum": selected.get("Sum"),
    }


def measure_group(module, packages, profiles, root):
    rows = json.loads(subprocess.check_output([
        "go", "run", HELPER, "-root", str(root), "-module", module,
        "-profiles", ",".join(map(str, profiles)), *packages]))
    if [r["package"] for r in rows] != packages:
        raise ValueError("measurement does not match roster")
    return {"covered": sum(r["covered"] for r in rows),
            "total": sum(r["total"] for r in rows),
            "packages": rows, "profile_sha256": [digest(p) for p in profiles]}


def scoped_figure(result):
    """Derive entry 175 scope from the same exact compiler blocks."""
    scoped = {
        "owner_entry": 175,
        "exclusions": {"all_file_suffix": ".pb.go",
                       "node_files": list(SCOPED_EXCLUDED_NODE_FILES)},
        "aggregate": {"covered": 0, "total": 0},
        "file_gaps": [],
        "excluded_files": [],
    }
    for group, module in (("node", NODE), ("common", COMMON)):
        part = {"covered": 0, "total": 0, "packages": []}
        for row in result[group]["packages"]:
            files = row["files"]
            file_names = [f["file"] for f in files]
            if len(set(file_names)) != len(file_names):
                raise ValueError("duplicate file census")
            expected_dir = row["package"].removeprefix(module).lstrip("/")
            for f in files:
                name = f["file"]
                if (not name.endswith(".go") or name.startswith("/")
                        or any(p in ("", ".", "..") for p in name.split("/"))
                        or name.rpartition("/")[0] != expected_dir):
                    raise ValueError("file outside its exact package")
                if (type(f["covered"]) is not int or type(f["total"]) is not int
                        or not 0 <= f["covered"] <= f["total"]):
                    raise ValueError("invalid per-file statement counts")
            for field in ("covered", "total"):
                if sum(f[field] for f in files) != row[field]:
                    raise ValueError("file counts do not conserve package totals")
            if any(func["file"] not in file_names for func in row["below_90"]):
                raise ValueError("function outside file census")
            kept = [f for f in files if not excluded(module, f["file"])]
            pkg = {
                "package": row["package"],
                "covered": sum(f["covered"] for f in kept),
                "total": sum(f["total"] for f in kept),
                "below_90": [f for f in row["below_90"]
                             if not excluded(module, f["file"])],
            }
            for f in files:
                item = {"group": group, "file": module + "/" + f["file"],
                        "covered": f["covered"], "total": f["total"],
                        "uncovered": f["total"] - f["covered"]}
                if excluded(module, f["file"]):
                    scoped["excluded_files"].append(item)
                elif item["uncovered"] > 0:
                    scoped["file_gaps"].append(item)
            part["packages"].append(pkg)
            for field in ("covered", "total"):
                part[field] += pkg[field]
        scoped[group] = part
        for field in ("covered", "total"):
            scoped["aggregate"][field] += part[field]
    scoped["file_gaps"].sort(key=lambda f: (-f["uncovered"], f["file"]))
    scoped["excluded_files"].sort(key=lambda f: f["file"])
    return scoped


def measure(args):
    packages = roster()
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if checkout != args.subject:
        raise ValueError("coverage subject is not the selected checkout")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    node_profiles, missing, node_measurement = node_profiles_for_measurement(
        args.normal_dir, args.subject, packages["node"], out)
    common_root, common_pin = selected_common()
    # A standalone invocation of the five cached Common packages, using the
    # Node module graph that selected them. This needs no additional downloads
    # for a different transitive graph and does not edit their source or tests.
    common_profile = run_tests(packages["common"], out, "common")
    result = {"schema": "standard-token-figure-v2", "subject": args.subject,
              "definition": "Claude A under contract section 6; owner entry 175 scoped completion figure",
              "node_measurement": node_measurement,
              "node_supplement_packages": missing, "common_pin": common_pin}
    result["node"] = measure_group(NODE, packages["node"], node_profiles, Path.cwd())
    result["common"] = measure_group(COMMON, packages["common"], [common_profile], common_root)
    result["aggregate"] = {field: sum(result[group][field] for group in ("node", "common"))
                           for field in ("covered", "total")}
    result["scoped"] = scoped_figure(result)
    validate(result, args.subject)
    raw = json.dumps(result, separators=(",", ":"))
    (out / "report.json").write_text(raw + "\n")
    display(result, args.subject)
    if args.publish:
        with args.publish.open("a", encoding="utf-8") as stream:
            stream.write("summary=" + encode_summary(result) + "\n")


def encode_summary(result):
    # Keep the cross-job environment value compact; the retained artifact
    # and the two rendered job summaries contain plain numbers and names.
    raw = json.dumps(result, separators=(",", ":")).encode()
    prefix = "figure-v2:" if result.get("schema") == "standard-token-figure-v2" else "figure-v1:"
    return prefix + base64.b64encode(zlib.compress(raw, 9)).decode("ascii")


def decode_summary(value):
    return json.loads(zlib.decompress(base64.b64decode(
        value.removeprefix("figure-v1:").removeprefix("figure-v2:"), validate=True)))


def fraction(row):
    if row["total"] == 0:
        return "0/0 (no in-scope statements)"
    return f'{row["covered"]}/{row["total"]} ({100 * row["covered"] / row["total"]:.2f}%)'


def validate(result, subject):
    if not re.fullmatch(r"[0-9a-f]{40}", subject) or result["subject"] != subject:
        raise ValueError("summary subject mismatch")
    expected = roster()
    aggregate = {"covered": 0, "total": 0}

    def valid_counts(row):
        if (type(row["covered"]) is not int or type(row["total"]) is not int
                or not 0 <= row["covered"] <= row["total"] or row["total"] <= 0):
            raise ValueError("invalid statement counts")

    for group in ("node", "common"):
        part = result[group]
        if [row["package"] for row in part["packages"]] != expected[group]:
            raise ValueError("summary roster mismatch")
        for row in part["packages"]:
            valid_counts(row)
            for func in row["below_90"]:
                valid_counts(func)
                if 10 * func["covered"] >= 9 * func["total"]:
                    raise ValueError("function not below threshold")
        for field in aggregate:
            if part[field] != sum(row[field] for row in part["packages"]):
                raise ValueError("summary package total mismatch")
            aggregate[field] += part[field]
    if aggregate != result["aggregate"]:
        raise ValueError("summary aggregate mismatch")
    if result.get("schema") == "standard-token-figure-v2" or "scoped" in result:
        if result["scoped"] != scoped_figure(result):
            raise ValueError("scoped summary diverges from exact file census")


def display(result, subject):
    validate(result, subject)
    lines = ["Standard-token regression scope — report only (Claude A definition, contract §6)",
             f"Subject: {subject}", f"Whole-package aggregate: {fraction(result['aggregate'])}"]
    if result.get("node_measurement") == "independent_full_roster":
        lines.append("Node input: independent full-roster normal run; primary coverage failed and was not used.")
    for group, prefix in (("node", NODE), ("common", COMMON)):
        module = result[group]
        lines.append(f"\nWhole-package {group.title()}: {fraction(module)} ({len(module['packages'])} packages)")
        for row in module["packages"]:
            lines.append(f"  {row['package']}: {fraction(row)}")
        under = [(row, func) for row in module["packages"] for func in row["below_90"]]
        lines.append(f"Functions below 90% ({len(under)}):")
        for _, func in under:
            lines.append(f"  {prefix}/{func['file']}:{func['line']} {func['name']}: {fraction(func)}")
    if "scoped" in result:
        scoped = result["scoped"]
        lines.extend(["", "Scoped figure — owner entry 175 (90% COMPLETED threshold; report only)",
                      "Excludes every *.pb.go and only these additional Node files:",
                      *SCOPED_EXCLUDED_NODE_FILES,
                      f"Scoped aggregate: {fraction(scoped['aggregate'])}"])
        for group, prefix in (("node", NODE), ("common", COMMON)):
            part = scoped[group]
            lines.append(f"\nScoped {group.title()}: {fraction(part)} ({len(part['packages'])} packages)")
            for row in part["packages"]:
                lines.append(f"  {row['package']}: {fraction(row)}")
            under = [f for row in part["packages"] for f in row["below_90"]]
            lines.append(f"Scoped functions below 90% ({len(under)}):")
            for f in under:
                lines.append(f"  {prefix}/{f['file']}:{f['line']} {f['name']}: {fraction(f)}")
        lines.append(f"\nScoped file gaps, largest first ({len(scoped['file_gaps'])} files):")
        for i, f in enumerate(scoped["file_gaps"], 1):
            lines.append(f"  {i}. {f['file']}: {f['uncovered']} uncovered; {fraction(f)}")
    lines.append("\nCommon pin: " + result["common_pin"]["selected_path"] + "@" +
                 result["common_pin"]["selected_version"])
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as stream:
            stream.write("\n<pre>\n" + text + "</pre>\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--normal-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--publish", type=Path)
    parser.add_argument("--display", action="store_true")
    args = parser.parse_args()
    if args.display:
        raw = os.environ.get("STANDARD_TOKEN_DIAGNOSTIC", "")
        if not raw:
            print("Standard-token figure unavailable: current measurement did not publish a complete report.")
            return
        display(decode_summary(raw), args.subject)
    else:
        if args.normal_dir is None or args.output is None:
            parser.error("--normal-dir and --output required")
        measure(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Standard-token figure unavailable: {error}", file=sys.stderr)
        sys.exit(1)
