#!/usr/bin/env python3
"""Reproduce FINAL-1 public expected data from immutable Git inputs only.

Usage: python3 derive_public_oracle.py SIMULATOR_REPO NODE_REPO COMMON_REPO PROXY_REPO
No native/simulator loader, output, network, or working-tree config is used.
"""
import base64
import copy
import hashlib
import json
import re
import subprocess
import sys
import tomllib

SIM = "12b79ab5dd327a7ef8605eb0ef571715d55f3f62"
NODE = "e5ddc37e955005869b16429b866a9f6eae457ff9"
COMMON = "f15e7a9fce708a937ffbff92749ac22b7cb61e12"
PROXY = "1d2aeee78423ea77b66ca7182445fb94115e6c4b"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def blob(repo, rev, path):
    return git(repo, "show", rev + ":" + path)


def selected_files(repo, rev, prefix=""):
    root = prefix + "/" if prefix else ""
    raw = git(repo, "ls-tree", "-rz", rev, "--", prefix) if prefix else git(repo, "ls-tree", "-rz", rev)
    files = {}
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        header, rawname = entry.split(b"\t", 1)
        mode, kind, oid = header.split()
        name = rawname.decode("utf-8")
        if mode not in (b"100644", b"100755") or kind != b"blob" or not name.startswith(root):
            raise ValueError("nonregular or foreign Git tree member: " + name)
        relative = name[len(root):]
        if relative in files or not relative:
            raise ValueError("duplicate/empty Git member")
        files[relative] = git(repo, "cat-file", "blob", oid.decode("ascii"))
    if not files:
        raise ValueError("empty source selection")
    return files


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hash1(files, prefix=""):
    # Go Hash1: sorted file names, SHA-256 hex, two spaces, name, newline;
    # outer SHA-256 encoded as standard base64.
    h = hashlib.sha256()
    for name in sorted(files):
        if "\n" in name:
            raise ValueError("invalid Hash1 member")
        h.update((sha(files[name]) + "  " + prefix + name + "\n").encode("utf-8"))
    return "h1:" + base64.b64encode(h.digest()).decode("ascii")


def typed_group(obj, fields):
    if set(obj) != set(fields):
        raise ValueError("typed config field mismatch: " + repr(set(obj) ^ set(fields)))
    for name, kind in fields.items():
        if type(obj[name]) is not kind:
            raise ValueError("typed config value mismatch: " + name)
    return copy.deepcopy(obj)


def check_versions(group):
    for version in group["WasmVMVersions"]:
        typed_group(version, {"StartEpoch": int, "Version": str})
    if not all(type(address) is str for address in group["TransferAndExecuteByUserAddresses"]):
        raise ValueError("typed transfer address mismatch")


def canonical_digest(group):
    body = json.dumps(group, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    # These selected values are ASCII and contain no Go-specific JSON escapes.
    if not body.isascii() or any(c in body for c in (b"<", b">", b"&")):
        raise ValueError("canonical encoding requires review")
    return sha(body)


def derive(sim, node, common, proxy):
    for repo, rev in ((sim, SIM), (node, NODE), (common, COMMON), (proxy, PROXY)):
        if git(repo, "rev-parse", rev + "^{commit}").decode().strip() != rev:
            raise ValueError("source commit mismatch")

    sim_mod = blob(sim, SIM, "go.mod").decode()
    node_mod = blob(node, NODE, "go.mod").decode()
    node_pin = "github.com/xorewa/mx-chain-go v0.0.0-20261202015736-e5ddc37e9550"
    common_pin = "github.com/xorewa/mx-chain-vm-common-go v0.0.0-20261130171718-f15e7a9fce70"
    for pin in (node_pin, common_pin, "github.com/multiversx/mx-chain-proxy-go v1.5.1"):
        if pin not in sim_mod:
            raise ValueError("simulator module selection mismatch")
    if common_pin not in node_mod:
        raise ValueError("node common selection mismatch")

    proxy_files = selected_files(proxy, PROXY)
    proxy_module_sum = hash1(proxy_files, "github.com/multiversx/mx-chain-proxy-go@v1.5.1/")
    proxy_sum_line = "github.com/multiversx/mx-chain-proxy-go v1.5.1 " + proxy_module_sum
    if proxy_sum_line not in blob(sim, SIM, "go.sum").decode().splitlines():
        raise ValueError("proxy Git object does not reproduce pinned module sum")

    node_files = selected_files(node, NODE, "cmd/node/config")
    proxy_config = selected_files(proxy, PROXY, "cmd/proxy/config")
    main_path = "cmd/chainsimulator/config/config.toml"
    override_path = "cmd/chainsimulator/config/nodeOverrideDefault.toml"
    main = blob(sim, SIM, main_path)
    override = blob(sim, SIM, override_path)
    # The full legacy TOML contains multiline inline tables outside the
    # public groups, accepted by the node's parser but not tomllib. Select
    # the five exact reviewed table sections before using the independent
    # parser. Repeated or absent headers are rejected.
    text = node_files["config.toml"].decode()
    sections = []
    for table in ("Hasher", "Marshalizer", "VirtualMachine.Execution",
                  "VirtualMachine.Querying", "VirtualMachine.GasConfig"):
        pattern = r"(?m)^\s*\[" + re.escape(table) + r"\][ \t]*(?:#.*)?$"
        starts = list(re.finditer(pattern, text))
        if len(starts) != 1:
            raise ValueError("missing/duplicate table " + table)
        start = starts[0]
        next_header = re.search(r"(?m)^[ \t]*\[[A-Za-z]", text[start.end():])
        end = start.end() + next_header.start() if next_header else len(text)
        sections.append(text[start.start():end])
    source = tomllib.loads("\n".join(sections))

    # Field census from selected node config/config.go:96–105, 639–669.
    vm_fields = {"WasmVMVersions": list, "TimeOutForSCExecutionInMilliseconds": int,
                 "WasmerSIGSEGVPassthrough": bool, "TransferAndExecuteByUserAddresses": list}
    groups = {
        "Hasher": typed_group(source["Hasher"], {"Type": str}),
        "Marshalizer": typed_group(source["Marshalizer"], {"Type": str, "SizeCheckDelta": int}),
        "VMExecution": typed_group(source["VirtualMachine"]["Execution"], vm_fields),
        "VMQuerying": typed_group(source["VirtualMachine"]["Querying"], dict(vm_fields, NumConcurrentVMs=int)),
        "VMGasConfig": typed_group(source["VirtualMachine"]["GasConfig"],
                                  {"ShardMaxGasPerVmQuery": int, "MetaMaxGasPerVmQuery": int}),
        "General": {"ChainID": "synthetic-sp214", "StartInEpochEnabled": False},
    }
    check_versions(groups["VMExecution"])
    check_versions(groups["VMQuerying"])
    # The selected input has exactly the numbered gas files. Choose the highest
    # numbered member, not a result from GetLatestGasScheduleFilename.
    numbered = []
    for name in node_files:
        if name.startswith("gasSchedules/"):
            match = re.fullmatch(r"gasSchedules/gasScheduleV([0-9]+)\.toml", name)
            if match is None:
                raise ValueError("unreviewed gas schedule member: " + name)
            numbered.append((int(match.group(1)), name))
    if not numbered or len({v for v, _ in numbered}) != len(numbered):
        raise ValueError("missing/ambiguous gas schedule versions")
    _, gas = max(numbered)

    def config_payload(values):
        return {"group_digests": {name: canonical_digest(group) for name, group in values.items()},
                "gas_relative_file": gas, "gas_sha256": sha(node_files[gas])}

    cli_groups = copy.deepcopy(groups)
    group_for_path = {
        "VirtualMachine.Execution.WasmVMVersions": "VMExecution",
        "VirtualMachine.Querying.WasmVMVersions": "VMQuerying",
    }
    applied = set()
    # Only two default overrides intersect the six public groups. The synthetic
    # final override is explicitly specified by the selected CLI case.
    for item in tomllib.loads(override.decode())["OverridableConfigTomlValues"]:
        if item["File"] != "config.toml":
            continue
        path = item["Path"]
        if path in group_for_path:
            if path in applied:
                raise ValueError("duplicate VM override")
            cli_groups[group_for_path[path]]["WasmVMVersions"] = copy.deepcopy(item["Value"])
            applied.add(path)
        elif path.startswith(("VirtualMachine.", "Hasher.", "Marshalizer.", "GeneralSettings.")):
            raise ValueError("unreviewed public group override: " + path)
    if applied != set(group_for_path):
        raise ValueError("missing reviewed VM overrides")
    check_versions(cli_groups["VMExecution"])
    check_versions(cli_groups["VMQuerying"])
    cli_groups["General"]["ChainID"] = "synthetic-sp214-cli"

    return {
        "schema": "sp214-public-config-oracle-v1",
        "simulator_commit": SIM,
        "simulator_source_hash1": hash1(selected_files(sim, SIM)),
        "node_commit": NODE,
        "common_commit": COMMON,
        "proxy_commit": PROXY,
        "selected_node_config": config_payload(groups),
        "compiled_cli_config": {
            "acquisition": {
                "node_tree_hash1": hash1(node_files),
                "proxy_tree_hash1": hash1(proxy_config),
                "node_file_count": len(node_files),
                "proxy_file_count": len(proxy_config),
                "main_config_sha256": sha(main),
                "override_config_sha256": sha(override),
            },
            "in_process": config_payload(cli_groups),
        },
    }


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    print(json.dumps(derive(*sys.argv[1:]), sort_keys=True, indent=2))
