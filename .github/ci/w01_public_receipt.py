#!/usr/bin/env python3
"""Offline receiver for existing public W01 receipt formats, not a runner."""

import argparse
import hashlib
import json
from pathlib import Path
import re

import w01_native_loader_receipt as native_loader
import w01_integrated_loader_receipt as integrated_loader
import w01_d16_owner_receipt as d16_owner
import w01_d16_operator_handoff as d16_operator
import w01_d16_native_aggregate as d16_aggregate


class ReceiptError(ValueError):
    """A supplied receipt cannot be bound to the stated subject."""


def require(condition, description):
    if not condition:
        raise ReceiptError(description)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_hex(value, length):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate receipt key")
        result[key] = value
    return result


def read_receipt(path, expected_digest):
    require(valid_hex(expected_digest, 64), "invalid expected receipt digest")
    raw = Path(path).read_bytes()
    require(digest(raw) == expected_digest, "receipt digest mismatch")
    data = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    require(isinstance(data, dict), "receipt is not an object")
    return data


def object_field(data, key):
    value = data.get(key)
    require(isinstance(value, dict), "missing or invalid " + key)
    return value


def nonnegative(data, key):
    value = data.get(key)
    require(type(value) is int and value >= 0, "missing or invalid " + key)
    return value


def identity(data, key, length):
    value = data.get(key)
    require(valid_hex(value, length), "missing or invalid " + key)
    return value


def normalize_static_stage(data):
    """Project the exact existing F4 offline public summary, preserving its hash."""
    if data.get("schema") != "f4-sp213-offline-static-summary-v1":
        return data
    require(data.get("status") == "SEALED-ONLY-UNADMITTED" and
            data.get("completion_record") is False and data.get("lifecycle_runtime") is False and
            "runtime_observations" in data and data["runtime_observations"] is None,
            "invalid F4 offline stage disposition")
    sources = object_field(data, "sources")
    projection = dict(data)
    for source, target in (("node", "node"), ("deploy", "builder"),
                           ("proxy", "proxy"), ("material", "runner_material")):
        entry = object_field(sources, source)
        projection[target] = identity(entry, "commit", 40)
        projection[target + "_tree"] = identity(entry, "tree", 40)
    return projection


def source_tuple(data, *, outcome=False):
    fields = ("node", "builder", "proxy", "runner_material")
    if outcome or "selected_source_tuple" in data:
        src = object_field(data, "sources" if outcome else "selected_source_tuple")
    else:
        # Existing public F3 stage summary, without a derived static wrapper.
        identity(data, "stage_record_sha256", 64)
        src = data
    runner = "runner" if outcome else "runner_material"
    names = ("node", "builder", "proxy", runner)
    return {key: identity(src, name, 40) for key, name in zip(fields, names)}


def receive(static, static_hash, outcome=None, outcome_hash=None,
            linked=None, linked_hash=None, loader_receipt=None, ordinary_receipt=None,
            integrated_receipt=None, d16_receipt=None, d16_handoffs=None,
            d16_native_aggregate=None):
    """Bind actual fields from existing source and outcome receipts only.

    The current public outcome schema does not carry consumed configuration
    values or a per-role binary artifact binding. A historical linked binary
    readback is consequently never promoted to an actual runtime observation.
    """
    static = normalize_static_stage(static)
    selected = source_tuple(static)
    manifest = identity(static, "manifest_sha256", 64)
    native = identity(static, "native_identity", 64)
    roles = nonnegative(static, "role_count")
    members = nonnegative(static, "member_count")
    result = {
        "scope": "W01 public receipt identity and observed startup facts only",
        "static_receipt_sha256": static_hash,
        "selected_source_tuple": selected,
        "manifest_sha256": manifest,
        "native_identity": native,
        "static_member_count": members,
        "static_role_count": roles,
        "outcome_receipt_sha256": outcome_hash,
        "actual_observed_public_startup_facts": None,
        "phase_exit": None,
        "linked_build_info_receipt": None,
        "remaining_required_evidence": {
            "actual_effective_configuration_values_by_role": None,
            "actual_effective_runtime_dependency_graph": None,
            "source_bound_consumed_configuration_and_transition_receipts": None,
        },
        "runtime_qualification": None,
    }
    outcome_roles = None
    if outcome is not None:
        require(source_tuple(outcome, outcome=True) == selected, "source tuple mismatch")
        require(identity(outcome, "manifest_sha256", 64) == manifest, "manifest mismatch")
        require(identity(outcome, "native_identity", 64) == native, "native identity mismatch")
        actual_roles = nonnegative(outcome, "issued_role_count")
        role_logs = object_field(outcome, "role_log_sha256")
        outcome_roles = tuple(role_logs)
        require(actual_roles == len(role_logs) <= roles, "published role count mismatch")
        require(all(isinstance(values, list) and values and
                    all(valid_hex(value, 64) for value in values)
                    for values in role_logs.values()), "invalid public role receipt digest")
        # Retain the aggregate identity, not the role-to-log mapping.
        role_binding = digest(json.dumps(role_logs, sort_keys=True, separators=(",", ":")).encode())
        phase_records = outcome.get("phases")
        require(isinstance(phase_records, list), "missing phase receipts")
        phases = {}
        for row in phase_records:
            require(isinstance(row, dict), "invalid phase receipt")
            name = row.get("name")
            require(isinstance(name, str) and name and name not in phases,
                    "invalid or repeated phase name")
            phases[name] = nonnegative(row, "exit")
        required_phases = ("start", "health", "shutdown")
        require(all(name in phases for name in required_phases), "missing startup phase receipt")
        health = object_field(outcome, "health")
        samples = nonnegative(health, "samples")
        valid = nonnegative(health, "valid_samples")
        consecutive = nonnegative(health, "max_consecutive_valid")
        require(consecutive <= valid <= samples, "inconsistent health sample counts")
        require(type(outcome.get("start_inside_window")) is bool, "missing startup window observation")
        result["actual_observed_public_startup_facts"] = {
            "published_role_count": actual_roles,
            "unobserved_role_count": roles - actual_roles,
            "role_receipt_binding_sha256": role_binding,
            "health_samples": samples,
            "valid_health_samples": valid,
            "maximum_consecutive_valid": consecutive,
            "start_inside_approved_window": outcome["start_inside_window"],
            "cleanup_exit": nonnegative(outcome, "ports_after_exit"),
        }
        result["phase_exit"] = {name: phases[name] for name in required_phases}
    if linked is not None:
        subject = identity(linked, "subject", 40)
        artifact = identity(linked, "artifact_sha256", 64)
        buildinfo = identity(linked, "buildinfo_sha256", 64)
        matched = [role for role, source in selected.items() if source == subject]
        result["linked_build_info_receipt"] = {
            "receipt_sha256": linked_hash,
            "source_subject": subject,
            "artifact_sha256": artifact,
            "buildinfo_sha256": buildinfo,
            "selected_source_roles": matched,
            # Existing public seal/outcome schemas do not identify a specific
            # role's binary artifact digest. Source identity alone is insufficient.
            "selected_binary_binding": None,
            "disposition": "source_matched_artifact_unbound" if matched else "source_mismatch",
        }
    if loader_receipt is not None:
        metadata, log, hashes = loader_receipt
        result["offline_native_role_loader_receipt"] = native_loader.reconcile(
            metadata, log, hashes, selected, manifest, native, roles, members,
            static.get("stage_record_sha256"), outcome_roles)
    if ordinary_receipt is not None:
        metadata, log, hashes = ordinary_receipt
        metadata = normalize_static_stage(metadata)
        require(identity(metadata, "node_tree", 40) == identity(static, "node_tree", 40),
                "ordinary loader selected tree mismatch")
        result["offline_generated_role_ordinary_receipt"] = native_loader.reconcile_ordinary(
            metadata, log, hashes, selected, manifest, native, roles, members,
            static.get("stage_record_sha256"), outcome_roles)
    if integrated_receipt is not None:
        result["offline_integrated_public_loader_receipt"] = integrated_loader.reconcile(
            *integrated_receipt, static, selected)
    if d16_receipt is not None:
        result["offline_d16_owner_aggregate_intake"] = d16_owner.reconcile(
            *d16_receipt, static, selected, outcome, outcome_hash)
    if d16_handoffs is not None:
        require(d16_receipt is not None, "D16 operator handoff requires received bound observations")
        handoffs, public_receipt = d16_handoffs
        public_receipts = [public_receipt] if public_receipt is not None else []
        if outcome is not None:
            public_receipts.append((outcome, outcome_hash))
        intake = result["offline_d16_owner_aggregate_intake"]
        intake["operator_role_log_associations"] = d16_operator.reconcile(
            d16_receipt[0], d16_receipt[2], intake, handoffs, public_receipts)
    if d16_native_aggregate is not None:
        require(d16_receipt is not None and d16_handoffs is not None,
                "D16 native aggregate requires bound observations and public associations")
        intake = result["offline_d16_owner_aggregate_intake"]
        intake["native_aggregate_receipts"] = [d16_aggregate.reconcile(
            *d16_native_aggregate, d16_receipt[0], d16_receipt[2], intake)]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", required=True)
    parser.add_argument("--static-sha256", required=True)
    parser.add_argument("--outcome")
    parser.add_argument("--outcome-sha256")
    parser.add_argument("--linked")
    parser.add_argument("--linked-sha256")
    parser.add_argument("--native-loader-public-dir")
    parser.add_argument("--native-loader-seal-sha256")
    parser.add_argument("--ordinary-loader-public-dir")
    parser.add_argument("--ordinary-loader-seal-sha256")
    parser.add_argument("--integrated-loader-receipt")
    parser.add_argument("--integrated-loader-receipt-sha256")
    parser.add_argument("--integrated-loader-manifest")
    parser.add_argument("--integrated-loader-manifest-sha256")
    parser.add_argument("--integrated-loader-origin-manifest")
    parser.add_argument("--integrated-loader-origin-manifest-sha256")
    parser.add_argument("--d16-bound-observation", action="append", default=[])
    parser.add_argument("--d16-bound-observation-sha256", action="append", default=[])
    parser.add_argument("--d16-manifest")
    parser.add_argument("--d16-manifest-sha256")
    parser.add_argument("--d16-operator-role-log-handoff", action="append", default=[])
    parser.add_argument("--d16-operator-role-log-handoff-sha256", action="append", default=[])
    parser.add_argument("--d16-public-role-log-receipt")
    parser.add_argument("--d16-public-role-log-receipt-sha256")
    parser.add_argument("--d16-native-aggregate-request")
    parser.add_argument("--d16-native-aggregate-request-sha256")
    parser.add_argument("--d16-native-aggregate-result")
    parser.add_argument("--d16-native-aggregate-result-sha256")
    args = parser.parse_args(argv)
    try:
        require(bool(args.outcome) == bool(args.outcome_sha256),
                "outcome file and digest must be supplied together")
        require(bool(args.linked) == bool(args.linked_sha256),
                "linked file and digest must be supplied together")
        require(bool(args.native_loader_public_dir) == bool(args.native_loader_seal_sha256),
                "native loader public directory and seal digest must be supplied together")
        require(bool(args.ordinary_loader_public_dir) == bool(args.ordinary_loader_seal_sha256),
                "ordinary loader public directory and seal digest must be supplied together")
        integrated_args = (args.integrated_loader_receipt, args.integrated_loader_receipt_sha256,
                           args.integrated_loader_manifest, args.integrated_loader_manifest_sha256)
        origin_args = (args.integrated_loader_origin_manifest, args.integrated_loader_origin_manifest_sha256)
        require(all(integrated_args) or not any(integrated_args), "integrated receipt and manifest hashes required")
        require((all(origin_args) and all(integrated_args)) or not any(origin_args),
                "integrated origin manifest and hash required together")
        d16_args = (args.d16_manifest, args.d16_manifest_sha256)
        require(len(args.d16_bound_observation) == len(args.d16_bound_observation_sha256) and
                (all(d16_args) if args.d16_bound_observation else not any(d16_args)),
                "D16 manifest and observation digests required")
        public_log_args = (args.d16_public_role_log_receipt, args.d16_public_role_log_receipt_sha256)
        require(len(args.d16_operator_role_log_handoff) == len(args.d16_operator_role_log_handoff_sha256)
                and (not args.d16_operator_role_log_handoff or args.d16_bound_observation)
                and ((all(public_log_args) and args.d16_operator_role_log_handoff) or not any(public_log_args)),
                "D16 operator handoffs and receipt digests required")
        aggregate_args = (args.d16_native_aggregate_request, args.d16_native_aggregate_request_sha256,
                          args.d16_native_aggregate_result, args.d16_native_aggregate_result_sha256)
        require((all(aggregate_args) and args.d16_operator_role_log_handoff) or not any(aggregate_args),
                "D16 native aggregate request/result and public associations required")
        static = read_receipt(args.static, args.static_sha256)
        outcome = read_receipt(args.outcome, args.outcome_sha256) if args.outcome else None
        linked = read_receipt(args.linked, args.linked_sha256) if args.linked else None
        loader_receipt = (native_loader.read_public_receipt(
            args.native_loader_public_dir, args.native_loader_seal_sha256)
            if args.native_loader_public_dir else None)
        ordinary_receipt = (native_loader.read_public_receipt(
            args.ordinary_loader_public_dir, args.ordinary_loader_seal_sha256, ordinary=True)
            if args.ordinary_loader_public_dir else None)
        integrated_receipt = (
            read_receipt(*integrated_args[:2]), integrated_args[1],
            read_receipt(*integrated_args[2:]), integrated_args[3],
            read_receipt(*origin_args) if all(origin_args) else None, origin_args[1]
        ) if all(integrated_args) else None
        d16_receipt = (read_receipt(*d16_args), d16_args[1],
                       [(read_receipt(path, sha), sha) for path, sha in zip(
                           args.d16_bound_observation, args.d16_bound_observation_sha256)]) \
            if args.d16_bound_observation else None
        d16_handoffs = ([(read_receipt(path, sha), sha) for path, sha in zip(
                            args.d16_operator_role_log_handoff, args.d16_operator_role_log_handoff_sha256)],
                        (read_receipt(*public_log_args), public_log_args[1]) if all(public_log_args) else None
                        ) if args.d16_operator_role_log_handoff else None
        aggregate_receipt = (read_receipt(*aggregate_args[:2]), aggregate_args[1],
                             read_receipt(*aggregate_args[2:]), aggregate_args[3]) if all(aggregate_args) else None
        result = receive(static, args.static_sha256, outcome, args.outcome_sha256,
                         linked, args.linked_sha256, loader_receipt, ordinary_receipt, integrated_receipt,
                         d16_receipt, d16_handoffs, aggregate_receipt)
    except (ReceiptError, native_loader.NativeLoaderReceiptError, json.JSONDecodeError, OSError, UnicodeError):
        # Do not echo receipt contents or local paths on failure.
        parser.exit(1, "W01 public receipt validation failed\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
