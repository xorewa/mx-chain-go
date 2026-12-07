"""Reconcile the active build graph with an exact W01 Git source delta.

This is a static inventory, not runtime, semantic reachability or admission.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess


INPUT_FIELDS = ("GoFiles", "CgoFiles", "CFiles", "CXXFiles", "MFiles", "HFiles",
                "FFiles", "SFiles", "SwigFiles", "SwigCXXFiles", "SysoFiles", "EmbedFiles")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def packages(raw):
    decoder = json.JSONDecoder()
    result = {}
    while raw.strip():
        row, end = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[end:]
        name = row["ImportPath"]
        if name in result or row.get("Error") or row.get("Incomplete"):
            raise ValueError("duplicate or incomplete build graph")
        result[name] = row
    if not result or any(dep not in result and dep != "C"
                         for row in result.values() for dep in row.get("Imports", ())):
        raise ValueError("incomplete dependency closure")
    return result


def inventory(root, graph, old, current):
    """Bind compiled input files and all transitive import consumers, not call paths."""
    owners, reverse, selected = defaultdict(set), defaultdict(set), {}
    for name, row in graph.items():
        for dep in row.get("Imports", ()):
            reverse[dep].add(name)
        directory = Path(row["Dir"]) if "Dir" in row else None
        if directory is None or not directory.is_relative_to(root):
            continue
        rel = directory.relative_to(root)
        files = sorted({str(rel / value) for field in INPUT_FIELDS for value in row.get(field, ())})
        if any(path not in current for path in files):
            raise ValueError("active local source is not in the selected Git tree")
        selected[name] = {"inputs": files, "imports": sorted(row.get("Imports", ()))}
        for path in files:
            owners[path].add(name)
    delta = {}
    cache = {}
    for path in sorted(old.keys() | current.keys()):
        if old.get(path) == current.get(path):
            continue
        owner = tuple(sorted(owners[path]))
        if owner not in cache:
            seen, queue = set(owner), list(owner)
            while queue:
                for user in reverse[queue.pop()] - seen:
                    seen.add(user)
                    queue.append(user)
            cache[owner] = sorted(seen - set(owner))
        delta[path] = {"old": old.get(path), "current": current.get(path),
                       "active_packages": owner, "import_consumers": cache[owner]}
    return {"active_local_packages": selected, "delta": delta,
            "tree_file_count": len(current), "tree_identity_sha256": digest(current),
            "status_counts": dict(Counter("added" if x["old"] is None else
                                       "removed" if x["current"] is None else "changed"
                                       for x in delta.values())),
            "delta_active_inputs": sum(bool(x["active_packages"]) for x in delta.values())}


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def tree(root, revision):
    rows = {}
    for item in git(root, "ls-tree", "-r", "-z", revision).split(b"\0"):
        if item:
            header, name = item.split(b"\t", 1)
            rows[name.decode()] = header.decode()
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--go-list", type=Path, required=True)
    args = parser.parse_args()
    root = Path.cwd().resolve()
    if git(root, "rev-parse", "HEAD").decode().strip() != args.subject or git(
            root, "diff", "--name-only", args.subject):
        raise ValueError("selected source tree mismatch")
    raw = args.go_list.read_text()
    result = inventory(root, packages(raw), tree(root, args.base), tree(root, args.subject))
    result.update({"schema": "w01-static-source-consumer-v1", "base": args.base,
                   "subject": args.subject, "go_list_sha256": hashlib.sha256(raw.encode()).hexdigest(),
                   "scope": "active build import graph only; no runtime or source admission"})
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
