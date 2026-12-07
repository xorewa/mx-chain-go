#!/usr/bin/env python3
"""Rebind invariant public expected data to local selected inputs, not an admitted oracle."""
import importlib.util
import json
import sys
import subprocess
from pathlib import Path

NODE = "0bfe3272daa91327bf6f1aab1f1d5f05a024914e"
SIM = "dfc2d039d97eaa82e475351e995d50b4d260b6d7"
PROXY = "77e21eb598b1d87f507ab5edc108c06d30339fd5"
NODE_PATHS = (
    "config/config.go", "node/customConfigsDefault.go",
    "testscommon/realConfigsHandling.go", "node/chainSimulator/configs/configs.go",
    "config/overridableConfig/configOverriding.go",
)
SIM_PATHS = (
    "pkg/proxy/configs/qual_sp214_selected_config_qualification_test.go",
    "pkg/proxy/configs/qual_sp214_cli_binding_test.go",
    "pkg/proxy/configs/qual_sp214_proxy_binding_test.go",
    "pkg/proxy/configs/qual_sp214_public_oracle_test.go",
    "qualification/sp214/public-expected-data.md",
    "cmd/chainsimulator/config/config.toml",
    "cmd/chainsimulator/config/nodeOverrideDefault.toml",
)

def create(sim, node, proxy):
    helper_path = Path(node)/"docs/drwa/sp214/derive_public_oracle.py"
    committed_helper = subprocess.check_output(["git", "-C", node, "show", NODE+":docs/drwa/sp214/derive_public_oracle.py"])
    if helper_path.read_bytes() != committed_helper:
        raise ValueError("working helper differs from immutable source")
    spec = importlib.util.spec_from_file_location("prior_derivation", helper_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    old = json.loads(mod.blob(node, NODE, "docs/drwa/sp214/sp214-public-config-oracle-v1.json"))
    if old["simulator_commit"] != mod.SIM or old["node_commit"] != mod.NODE or old["proxy_commit"] != mod.PROXY:
        raise ValueError("historical subject mismatch")
    if mod.sha(mod.blob(node, NODE, "docs/drwa/sp214/sp214-public-config-oracle-v1.json")) != "74c629bac7d5ae357d2c83d9a88d5e75a37401e54495b72a9640546a7644a0ee":
        raise ValueError("historical expected artifact drift")
    verified = {}
    for repo, old_rev, rev, paths in ((node,mod.NODE,NODE,NODE_PATHS),(sim,mod.SIM,SIM,SIM_PATHS)):
        if mod.git(repo,"rev-parse",rev+"^{commit}").decode().strip() != rev:
            raise ValueError("commit mismatch")
        for p in paths:
            a,b = mod.blob(repo,old_rev,p),mod.blob(repo,rev,p)
            if a != b:
                raise ValueError("public input/contract changed: "+p)
            verified[p] = mod.sha(b)
    # Reviewed delta: ReadAll delegates to the identity-returning variant;
    # same order and merge, same TOML decoder, digest observes the read.
    reviewed_delta = {
        "config/overrideConfigsHandler.go": "325378e4910fcfc885a239eb366b7c6f3ec8134162da3a18dd56efc2261e3e07",
        "config/tomlIdentity.go": "4e8d7d15998b9644a10565c386d9a05ba44b871d06ca9245c4714957bdd61c0a",
    }
    for path, expected in reviewed_delta.items():
        if mod.sha(mod.blob(sim,SIM,path)) != expected:
            raise ValueError("reviewed identity delta changed: "+path)
    old_tree = mod.selected_files(node,mod.NODE,"cmd/node/config")
    new_tree = mod.selected_files(node,NODE,"cmd/node/config")
    if old_tree != new_tree:
        raise ValueError("node config tree changed; rederive groups")
    proxy_tree = mod.selected_files(proxy,PROXY,"cmd/proxy/config")
    acquisition = old["compiled_cli_config"]["acquisition"].copy()
    if acquisition["node_tree_hash1"] != mod.hash1(new_tree) or acquisition["node_file_count"] != len(new_tree):
        raise ValueError("node acquisition data mismatch")
    acquisition["proxy_tree_hash1"] = mod.hash1(proxy_tree)
    acquisition["proxy_file_count"] = len(proxy_tree)
    # Deliberately not the consumer's oracle envelope schema or final tuple.
    return {
        "schema":"sp214-public-config-preview-not-admitted-v1",
        "oracle_admitted":False,
        "source_inputs":{"simulator_local_base":SIM,"node":NODE,"proxy":PROXY,"common":old["common_commit"]},
        "simulator_local_base_source_hash1":mod.hash1(mod.selected_files(sim,SIM)),
        "prospective_locked_simulator_commit":None,
        "prospective_locked_simulator_source_hash1":None,
        "same_source_contract_blobs":verified,
        "reviewed_identity_delta_blobs":reviewed_delta,
        "historical_oracle_sha256":"74c629bac7d5ae357d2c83d9a88d5e75a37401e54495b72a9640546a7644a0ee",
        "conditional_expected_payload":{
            "selected_node_config":old["selected_node_config"],
            "compiled_cli_config":{"acquisition":acquisition,"in_process":old["compiled_cli_config"]["in_process"]},
        },
        "limits":"Source-derived public expected payload only. Requires signed selected successor, authenticated distribution, effective configuration and exact independent review for admission.",
    }

if __name__ == "__main__":
    print(json.dumps(create(*sys.argv[1:]),sort_keys=True,indent=2))
