"""Join admitted native loader values to observed public runtime metrics.

The health probe reads every role once; the final status samples only the
manifest's TermUI role. Gascheck is a prelaunch file check, not a runtime API.
"""
import json
import re
from decimal import Decimal
from pathlib import PurePosixPath

from w01_native_loader_receipt import require, unique_json


def epoch_metric_fields(metrics_source, constants_source):
    """Derive the public metric-to-config field relation from native source."""
    names = dict(re.findall(r'\b(Metric\w+)\s*=\s*"(erd_[^"]+)"', constants_source))
    pairs = re.findall(
        r"SetUInt64Value\(common\.(Metric\w+),\s*uint64\(enableEpochs\.(\w+)\)\)",
        metrics_source)
    require(pairs and all(name in names for name, _ in pairs), "incomplete native epoch metric source")
    mapping = {names[name]: field for name, field in pairs}
    require(len(mapping) == len(pairs), "duplicate native epoch metric")
    return mapping


def role_endpoints(manifest):
    roles = {}
    for role in manifest["roles"]:
        name, argv = role["id"], role["argv"]
        require(argv.count("-rest-api-interface") == 1, "missing role status endpoint")
        endpoint = argv[argv.index("-rest-api-interface") + 1]
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", endpoint)
        require(match is not None and endpoint not in roles, "invalid or repeated role endpoint")
        require(name not in roles.values(), "duplicate runtime role")
        roles[endpoint] = name
    require(bool(roles), "empty role census")
    return roles


def metric_projection(response, e05, mapping, mode):
    require(response["code"] == "successful" and response["error"] == "", "runtime status failed")
    metrics = response["data"]["metrics"]
    epoch = metrics["erd_epoch_number"]
    require(type(epoch) is int and epoch >= 0, "invalid reported epoch")
    require(metrics["erd_node_type"] == mode, "reported node type mismatch")
    expected = {
        "erd_chain_id": e05["ChainID"],
        **{metric: e05["EpochActivations"][field] for metric, field in mapping.items()},
        "erd_min_gas_price": int(e05["FeeSource"]["MinGasPrice"]),
        "erd_gas_per_data_byte": int(e05["FeeSource"]["GasPerDataByte"]),
    }
    applicable = [row for row in e05["ChainParameters"] if row["EnableEpoch"] <= epoch]
    require(bool(applicable), "no applicable chain parameters")
    params = max(applicable, key=lambda row: row["EnableEpoch"])
    for field, metric in (
        ("RoundDuration", "erd_round_duration"),
        ("RoundsPerEpoch", "erd_rounds_per_epoch"),
        ("ShardConsensusGroupSize", "erd_shard_consensus_group_size"),
        ("MetachainConsensusGroupSize", "erd_meta_consensus_group_size"),
    ):
        expected[metric] = params[field]
    require(all(type(metrics.get(name)) is type(value) and metrics[name] == value
                for name, value in expected.items()), "observed effective configuration mismatch")
    modifier = (e05["FeeSource"]["GasPriceModifier"]
                if epoch >= e05["EpochActivations"]["GasPriceModifierEnableEpoch"] else 1)
    require(Decimal(str(metrics["erd_gas_price_modifier"])) == Decimal(str(modifier)),
            "observed gas modifier mismatch")
    return {name: metrics[name] for name in (
        *expected, "erd_epoch_number", "erd_round_time", "erd_gas_price_modifier",
        "erd_node_type", "erd_shard_id", "erd_num_shards_without_meta", "erd_app_version")}


def reconcile_runtime(manifest, loader, health, status, gascheck, phases, mapping):
    """Inputs must have been verified against independently retained seals."""
    expected_phases = ("preflight", "gascheck", "start", "health", "status", "shutdown")
    actual_phases = [(row["name"], row["exit"]) for row in phases["results"]]
    require(phases["start_inside_window"] is True and
            actual_phases == [(name, 0) for name in expected_phases], "runtime not successful")
    endpoints = role_endpoints(manifest)
    roles = set(endpoints.values())
    groups = {}
    for group in loader["e05"]:
        for role in group["RoleIDs"]:
            require(role not in groups, "duplicate E05 role")
            groups[role] = group
    require(set(groups) == roles, "E05 role census mismatch")
    observations = {}
    for line in health.splitlines():
        match = re.match(r"^(validator|observer) ([0-9]+) (\{.*\})$", line)
        if match is None:
            continue
        mode, port, raw = match.groups()
        role = endpoints.get("127.0.0.1:" + port)
        require(role in roles and role.startswith(mode) and role not in observations,
                "unexpected or duplicate runtime role")
        observations[role] = metric_projection(json.loads(raw, object_pairs_hook=unique_json),
                                               groups[role], mapping, mode)
    require(set(observations) == roles, "incomplete runtime role census")

    final_role = endpoints.get(manifest["termui"]["target_endpoint"])
    require(final_role in roles, "unknown final status role")
    final = metric_projection(json.loads(status, object_pairs_hook=unique_json),
                              groups[final_role], mapping,
                              observations[final_role]["erd_node_type"])
    require(final["erd_shard_id"] == observations[final_role]["erd_shard_id"],
            "final status shard mismatch")
    require(final["erd_app_version"] == observations[final_role]["erd_app_version"],
            "final status binary mismatch")

    schedule = manifest["gas_schedule"]
    require(gascheck["expected_sha256"] == schedule["generated_sha256"], "gascheck schedule mismatch")
    require(gascheck["expectation"] == "carrier section " + schedule["section_sha256"],
            "gascheck section mismatch")
    gas_roles = {}
    for row in gascheck["roles"]:
        role = row["role"]
        require(role in roles and role not in gas_roles and row["carrier_section"] is True
                and row["sha256"] == schedule["generated_sha256"]
                and PurePosixPath(row["file"]) == PurePosixPath(schedule["active_file"]),
                "gascheck role mismatch")
        gas_roles[role] = row["sha256"]
    require(set(gas_roles) == roles, "incomplete gascheck role census")
    return {
        "role_metrics": observations,
        "final_status": {"role": final_role, "metrics": final},
        "native_epoch_metric_field_count": len(mapping),
        "prelaunch_gascheck": gas_roles,
        "phase_exit": dict(actual_phases),
        "scope": "initial runtime metrics for all roles, final status for TermUI role; "
                 "unreported reader values are offline loader observations only",
    }
