"""Default-node qualification footprint ratchet; not a release acceptance test.

Based on the dependency-JSON decoding and compiled-file inventory methods of
the independent production-purity review (2026-12-10). Run from the repo root.
The scope is conservative: mixed files named in that review and sources with
qualification vocabulary are inventoried even if dead-code elimination removes
their named symbols. Linked symbols are attributed to their source declaration
or DWARF subprogram definition, never shared package identifiers. This is a structural regression check, not a semantic
classifier of arbitrary unlabelled source code. No runtime invocation of the
node is performed. Exit 1 means additions; exit 2 means removal-only drift
requiring a reviewed allowlist shrink; exit 0 means an exact match.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

MODULE = "github.com/multiversx/mx-chain-go"
HERE = Path(__file__).resolve().parent
MARKER = re.compile(
    r"synthetic|experimental|localnet|d16qualification|\bD16[A-Z]|"
    r"qualificationeffectiveactivation|claimattribution|claimallocation",
    re.I,
)
# Named mixed/non-obviously named locations in H1-H4 and M1-M9.
REVIEW_FILES = frozenset("""
cmd/node/drwaStartupRecord.go
cmd/node/drwaStartupPublicData.go
factory/core/drwaSyntheticLifecycle.go
factory/processing/drwaSyntheticLifecycle.go
factory/processing/processComponents.go
factory/processing/drwaFinalityImport.go
process/drwa/holderProfileDecisionStage.go
process/drwa/holderNativeWriterAuthority.go
process/drwa/holderFinalDecisionReader.go
process/drwa/registrationAckWitnessService.go
process/drwa/registrationAckLocalSource.go
process/drwa/claimAttributionContinuity.go
process/drwa/authorityConstitution.go
process/drwa/d01HolderEnrollment.go
process/drwa/d01EnrollmentAssessment.go
process/drwa/rootR04Fields.go
process/drwa/rootNativeFenceReader.go
""".split())
FILE_KEYS = ("GoFiles", "CgoFiles", "CFiles", "CXXFiles", "HFiles", "SFiles", "SysoFiles", "EmbedFiles")


def decode_graph(raw):
    decoder = json.JSONDecoder()
    while raw.strip():
        obj, end = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[end:]
        yield obj


def inventory(graph):
    """Return compiled-scope records and exact source-file manifest."""
    records, selected_sources = set(), {}
    for pkg in graph:
        path = pkg["ImportPath"]
        local = path == MODULE or path.startswith(MODULE + "/")
        selected_package = bool(MARKER.search(path))
        for key in FILE_KEYS:
            for name in pkg.get(key, []):
                relative = path.removeprefix(MODULE + "/") + "/" + name
                if not local and not selected_package:
                    continue
                source = Path(pkg["Dir"], name)
                body = source.read_text(errors="replace") if name.endswith(".go") else ""
                if not (selected_package or relative in REVIEW_FILES or MARKER.search(name) or MARKER.search(body)):
                    continue
                records.add("file\t" + path + "/" + name)
                if name.endswith(".go"):
                    selected_sources[str(source.resolve())] = {
                        "path": str(source.resolve()), "import_path": path,
                        "name": path + "/" + name, "whole_package": selected_package,
                    }
                records.add("package\t" + path)
        if selected_package:
            records.add("package\t" + path)
    return records, list(selected_sources.values())


def compare(expected, actual):
    additions, removals = actual - expected, expected - actual
    for item in sorted(additions):
        print("ADDED\t" + item)
    for item in sorted(removals):
        print("REMOVED\t" + item)
    print(f"expected={len(expected)} actual={len(actual)} added={len(additions)} removed={len(removals)}")
    # Require the reviewed list to shrink before an old entry can reappear.
    # Distinguish removal-only changes from forbidden additions in CI.
    return 1 if additions else 2 if removals else 0


def retain_unattributed(nm, definitions, unresolved):
    """Retain previously linked unresolved names only while actually linked.

    These names are not asserted to belong to a selected source file.
    Never silently remove them from the inventory merely because origin
    attribution is unavailable; exact names avoid package-wide matching.
    """
    if not unresolved or unresolved != sorted(set(unresolved)):
        raise ValueError("unattributed legacy names must be nonempty, unique and sorted")
    names = set(unresolved)
    for line in nm.splitlines():
        fields = line.strip().split(None, 2)
        if len(fields) != 3 or not re.fullmatch(r"[0-9a-fA-F]+", fields[0]):
            continue
        symbol = fields[2]
        if symbol in names and symbol not in definitions:
            definitions[symbol] = {"file": "", "line": 0,
                                   "kind": "legacy linked name; attribution unresolved"}
    return definitions


def collect(go, attribution_path=None):
    env = dict(os.environ, GOFLAGS="", GOWORK="off", GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local",
               GOOS="linux", GOARCH="amd64", CGO_ENABLED="1", GOEXPERIMENT="")
    def run(*args):
        return subprocess.check_output([go, *args], env=env, text=True)
    if run("version").split()[2] != "go1.26.11":
        raise ValueError("ratchet requires CI Go 1.26.11")
    graph = list(decode_graph(run("list", "-mod=readonly", "-buildvcs=false", "-deps", "-json", "./cmd/node")))
    if not any(p["ImportPath"] == MODULE + "/cmd/node" for p in graph):
        raise ValueError("default node absent from dependency graph")
    records, selected_sources = inventory(graph)
    with tempfile.TemporaryDirectory(prefix="drwa-purity-") as tmp:
        node = str(Path(tmp, "node"))
        run("build", "-mod=readonly", "-buildvcs=false", "-p", "1", "-o", node, "./cmd/node")
        nm = run("tool", "nm", node)
        if not nm.strip():
            raise ValueError("empty node symbol table")
        manifest = Path(tmp, "sources.json")
        manifest.write_text(json.dumps(selected_sources))
        nm_path = Path(tmp, "symbols.txt")
        nm_path.write_text(nm)
        definitions = json.loads(run("run", "-mod=readonly", "-buildvcs=false", "-p", "1",
                                     str(HERE / "default_production_purity_symbols.go"),
                                     node, str(manifest), str(nm_path)))
    definitions = retain_unattributed(
        nm, definitions, (HERE / "default_production_purity.unattributed").read_text().splitlines())
    if attribution_path:
        with attribution_path.open("w") as out:
            out.write("symbol\tfile\tline\tkind\n")
            for symbol, origin in sorted(definitions.items()):
                out.write(f"{symbol}\t{origin['file']}\t{origin['line']}\t{origin['kind']}\n")
    return records | {"symbol\t" + symbol for symbol in definitions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--allowlist", type=Path, default=HERE / "default_production_purity.allowlist")
    parser.add_argument("--inventory", type=Path, help="write measured inventory for review; does not change allowlist")
    parser.add_argument("--attribution", type=Path, help="write source attribution for measured symbols")
    args = parser.parse_args()
    if any(path and path.resolve() == args.allowlist.resolve() for path in (args.inventory, args.attribution)):
        raise ValueError("measurement may not rewrite the allowlist")
    expected_lines = args.allowlist.read_text().splitlines()
    if not expected_lines or expected_lines != sorted(set(expected_lines)):
        raise ValueError("allowlist must be nonempty, unique and sorted")
    actual = collect(args.go, args.attribution)
    if args.inventory:
        args.inventory.write_text("".join(item + "\n" for item in sorted(actual)))
    return compare(set(expected_lines), actual)


if __name__ == "__main__":
    raise SystemExit(main())
