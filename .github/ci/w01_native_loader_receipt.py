"""Receive the existing public native-role loader seal without running a node."""

import hashlib
import json
from pathlib import Path
import re


class NativeLoaderReceiptError(ValueError):
    """The bounded public role receipt cannot be reconciled."""


def require(condition, description):
    if not condition:
        raise NativeLoaderReceiptError(description)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_digest(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def verified_public_member(directory, name, expected):
    path = directory / name
    require(path.is_file() and not path.is_symlink(), "missing public receipt member")
    raw = path.read_bytes()
    require(digest(raw) == expected, "public receipt member digest mismatch")
    return raw


def seal_members(raw):
    result = {}
    for line in raw.decode("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        require(match is not None, "invalid public receipt seal row")
        value, name = match.groups()
        require(name not in result, "duplicate public receipt seal member")
        result[name] = value
    return result


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate public stage receipt key")
        result[key] = value
    return result


def read_public_receipt(directory, expected_seal, *, ordinary=False):
    """Read only the four known public receipt members; no other seal member."""
    require(isinstance(expected_seal, str) and re.fullmatch(r"[0-9a-f]{64}", expected_seal),
            "invalid expected public seal digest")
    directory = Path(directory)
    raw_seal = verified_public_member(directory, "SHA256SUMS", expected_seal)
    members = seal_members(raw_seal)
    names = ("public-stage-summary.json", "ordinary-role-loader.log", "ordinary-role-loader.exit") if ordinary else (
        "public-stage-summary.json", "native-loader.log", "native-loader.exit")
    require(all(name in members for name in names), "incomplete native loader public seal")
    stage, log, status = (verified_public_member(directory, name, members[name]) for name in names)
    require(status == b"0\n", "native loader did not complete")
    metadata = json.loads(stage, object_pairs_hook=unique_json)
    require(isinstance(metadata, dict), "invalid native loader public stage")
    return metadata, log.decode("utf-8"), {
        "seal_sha256": expected_seal,
        "stage_sha256": members[names[0]],
        "log_sha256": members[names[1]],
        "exit_sha256": members[names[2]],
    }


ROOT = "TestQualF3ReadinessSealedNativeLoaderReceipt"
ROLE = r"[A-Za-z0-9_-]{1,64}"
ROLE_ROW = re.compile(r"^\s*[A-Za-z0-9_.-]+:\d+: ROLE=(" + ROLE + r")\s+(.+)$")
PASS_ROW = re.compile(r"^\s*--- PASS: " + ROOT + r"/(" + ROLE + r") \([^)]+\)$")
ROOT_PASS = re.compile(r"^--- PASS: " + ROOT + r" \([^)]+\)$")
PUBLIC_IDENTITIES = ("main_sha256", "record_sha256", "identity_sha256", "epoch_sha256")
ORDINARY_FIELDS = (
    "ordinary_status_polling_interval_sec",
    "ordinary_address_converter_length",
    "ordinary_validator_converter_length",
    "ordinary_db_lookup_enabled",
)


LOG_ROTATION_FIELDS = (
    "ordinary_log_rotation_seconds",
    "ordinary_log_rotation_megabytes",
)


def ordinary_projection(fields):
    present = [name in fields for name in ORDINARY_FIELDS]
    if not any(present):
        return None
    require(all(present), "incomplete ordinary native loader projection")
    result = {}
    for name in ORDINARY_FIELDS[:3]:
        value = fields[name]
        require(re.fullmatch(r"[1-9][0-9]{0,8}", value), "invalid ordinary native loader value")
        result[name] = int(value)
    value = fields[ORDINARY_FIELDS[3]]
    require(value in ("true", "false"), "invalid ordinary native loader boolean")
    result[ORDINARY_FIELDS[3]] = value == "true"
    return result


def parse_completed_roles(log, expected_count):
    """Read public identity fields and the optional allowlisted ordinary projection only."""
    roles = {}
    passed = set()
    root_passes = 0
    for line in log.splitlines():
        if ROOT_PASS.fullmatch(line):
            root_passes += 1
        if "--- FAIL:" in line or line == "FAIL":
            raise NativeLoaderReceiptError("native loader contains a failure")
        pass_match = PASS_ROW.fullmatch(line)
        if pass_match:
            role = pass_match.group(1)
            require(role not in passed, "duplicate completed native loader role")
            passed.add(role)
        if " ROLE=" not in line:
            continue
        row_match = ROLE_ROW.fullmatch(line)
        require(row_match is not None, "invalid public native loader role row")
        role, text = row_match.groups()
        require(role not in roles, "duplicate public native loader role")
        fields = {}
        allowed = PUBLIC_IDENTITIES + ORDINARY_FIELDS
        # Other native log fields may contain whitespace. Do not parse,
        # persist, or interpret them.
        for name in allowed:
            matches = re.findall(r"(?:^|\s)" + name + r"=([^\s]*)", text)
            require(len(matches) < 2, "duplicate public native loader field")
            if matches:
                require(bool(matches[0]), "empty public native loader field")
                fields[name] = matches[0]
        identities = {}
        for name in PUBLIC_IDENTITIES:
            value = fields.get(name)
            require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value),
                    "invalid native loader input identity")
            identities[name] = value
        roles[role] = {
            "identities": identities,
            "ordinary": ordinary_projection(fields),
        }
    require(root_passes == 1 and bool(roles) and len(roles) == expected_count and set(roles) == passed,
            "incomplete native loader role census")
    return roles


def validate_stage(metadata, selected, manifest, native, role_count, member_count, expected_stage_identity):
    for name, value in selected.items():
        require(metadata.get(name) == value, "native loader selected source mismatch")
    require(metadata.get("manifest_sha256") == manifest and metadata.get("native_identity") == native,
            "native loader selected seal mismatch")
    require(type(metadata.get("role_count")) is int and metadata["role_count"] == role_count,
            "native loader selected role count mismatch")
    require(type(metadata.get("member_count")) is int and metadata["member_count"] == member_count,
            "native loader selected member count mismatch")
    stage_identity = metadata.get("stage_record_sha256")
    require(isinstance(stage_identity, str) and re.fullmatch(r"[0-9a-f]{64}", stage_identity),
            "invalid native loader stage record identity")
    if expected_stage_identity is not None:
        require(stage_identity == expected_stage_identity, "native loader stage record mismatch")
    return stage_identity


def reconcile(metadata, log, hashes, selected, manifest, native, role_count, member_count,
              expected_stage_identity, outcome_roles):
    stage_identity = validate_stage(metadata, selected, manifest, native, role_count, member_count,
                                    expected_stage_identity)
    roles = parse_completed_roles(log, role_count)
    names = sorted(roles)
    identities = {role: roles[role]["identities"] for role in names}
    ordinary = [
        {"role_sha256": digest(role.encode()), "ordinary": roles[role]["ordinary"]}
        for role in names if roles[role]["ordinary"] is not None
    ]
    return {
        "scope": "offline native loader component receipt only; not actual runtime or selected binary consumption",
        **hashes,
        "stage_record_sha256": stage_identity,
        "completed_offline_role_count": len(roles),
        "role_set_sha256": canonical_digest(names),
        "public_role_input_identities_sha256": canonical_digest(identities),
        "published_role_set_matches": None if outcome_roles is None else set(names) == set(outcome_roles),
        "ordinary_offline_role_observation_count": len(ordinary),
        "ordinary_offline_role_observations": ordinary or None,
        "selected_binary_binding": None,
        "runtime_qualification": None,
    }


PROBE_ROOT = "TestQualSP219W01GeneratedRoleOfflineLoader"
PROBE_ROW = re.compile(r"^\s*[A-Za-z0-9_.-]+:\d+: W01_ORDINARY_ROLE=(" + ROLE + r")\s+(.+)$")
PROBE_PASS = re.compile(r"^\s*--- PASS: " + PROBE_ROOT + r"/(" + ROLE + r") \([^)]+\)$")
PROBE_ROOT_PASS = re.compile(r"^--- PASS: " + PROBE_ROOT + r" \([^)]+\)$")
PROBE_IDENTITIES = (
    "manifest_sha256", "native_identity", "source_commit", "source_tree",
    "probe_sha256", "projection_sha256", "public_config_members_sha256",
    "main_sha256", "epoch_sha256",
)


def parse_ordinary_probe(log, expected_count, manifest, native_identity, source, tree):
    roles = {}
    passed = set()
    root_passes = 0
    helper = None
    for line in log.splitlines():
        if PROBE_ROOT_PASS.fullmatch(line):
            root_passes += 1
        if "--- FAIL:" in line or line == "FAIL":
            raise NativeLoaderReceiptError("ordinary probe contains a failure")
        match = PROBE_PASS.fullmatch(line)
        if match:
            role = match.group(1)
            require(role not in passed, "duplicate completed ordinary probe role")
            passed.add(role)
        if " W01_ORDINARY_ROLE=" not in line:
            continue
        row = PROBE_ROW.fullmatch(line)
        require(row is not None, "invalid ordinary probe role row")
        role, text = row.groups()
        require(role not in roles, "duplicate ordinary probe role")
        fields = {}
        for token in text.split():
            name, separator, value = token.partition("=")
            require(separator and name and value and name not in fields, "invalid ordinary probe field")
            fields[name] = value
        base_fields = set(PROBE_IDENTITIES + ORDINARY_FIELDS)
        require(set(fields) in (base_fields, base_fields | set(LOG_ROTATION_FIELDS)),
                "incomplete ordinary probe field set")
        for name in PROBE_IDENTITIES:
            length = 40 if name in ("source_commit", "source_tree") else 64
            require(re.fullmatch(r"[0-9a-f]{%d}" % length, fields[name]), "invalid ordinary probe identity")
        require(fields["manifest_sha256"] == manifest and fields["native_identity"] == native_identity and
                fields["source_commit"] == source and fields["source_tree"] == tree,
                "ordinary probe selected source mismatch")
        has_log_rotation = all(name in fields for name in LOG_ROTATION_FIELDS)
        identity = (fields["probe_sha256"], fields["projection_sha256"], has_log_rotation)
        require(helper is None or helper == identity, "ordinary probe helper mismatch")
        helper = identity
        ordinary = ordinary_projection(fields)
        if has_log_rotation:
            for name in LOG_ROTATION_FIELDS:
                value = fields[name]
                require(re.fullmatch(r"[1-9][0-9]{0,8}", value), "invalid ordinary log rotation argument")
                ordinary[name] = int(value)
        roles[role] = {
            "identities": {name: fields[name] for name in ("public_config_members_sha256", "main_sha256", "epoch_sha256")},
            "ordinary": ordinary,
        }
    require(root_passes == 1 and bool(roles) and len(roles) == expected_count and set(roles) == passed,
            "incomplete ordinary probe role census")
    return roles, helper[:2]


def reconcile_ordinary(metadata, log, hashes, selected, manifest, native_identity,
                       role_count, member_count, expected_stage_identity, outcome_roles):
    stage_identity = validate_stage(metadata, selected, manifest, native_identity, role_count, member_count,
                                    expected_stage_identity)
    tree = metadata.get("node_tree")
    require(isinstance(tree, str) and re.fullmatch(r"[0-9a-f]{40}", tree),
            "ordinary probe selected tree unavailable")
    roles, helper = parse_ordinary_probe(log, role_count, manifest, native_identity, selected["node"], tree)
    names = sorted(roles)
    identities = {role: roles[role]["identities"] for role in names}
    ordinary = [{"role_sha256": digest(role.encode()), "ordinary": roles[role]["ordinary"]} for role in names]
    return {
        "scope": "actual generated public role ordinary native-loader component only; not startup admission or runtime",
        **hashes,
        "stage_record_sha256": stage_identity,
        "source_tree": tree,
        "probe_sha256": helper[0],
        "projection_sha256": helper[1],
        "completed_offline_role_count": len(roles),
        "role_set_sha256": canonical_digest(names),
        "public_role_input_identities_sha256": canonical_digest(identities),
        "published_role_set_matches": None if outcome_roles is None else set(names) == set(outcome_roles),
        "ordinary_offline_role_observations": ordinary,
        "selected_binary_binding": None,
        "startup_admission": None,
        "runtime_qualification": None,
    }
