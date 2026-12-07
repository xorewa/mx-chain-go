"""Project the existing F4 integrated public owning-loader receipt, offline only."""

import math
from pathlib import PurePosixPath
import re

from w01_native_loader_receipt import canonical_digest, require


SCHEMA = "drwa-public-loader-receipt-v1"
MANIFEST_SCHEMA = "f3-sealed-localnet-manifest-v1"
MAINS = ("node/config/config_validator.toml", "node/config/config_observer.toml")
OVERLAY = "node/config/drwa.toml"
FILEGEN = "filegen/filegen"
READERS = {
    "node/config/api.toml": "common.LoadApiConfig",
    **{name: "common.LoadMainConfig" for name in MAINS},
    "node/config/economics.toml": "common.LoadEconomicsConfig",
    "node/config/enableEpochs.toml": "common.LoadEpochConfig",
    "node/config/enableRounds.toml": "common.LoadRoundConfig",
    "node/config/external.toml": "common.LoadExternalConfig",
    "node/config/fullArchiveP2P.toml": "common.LoadP2PConfig",
    "node/config/p2p.toml": "common.LoadP2PConfig",
    "node/config/prefs.toml": "common.LoadPreferencesConfig",
    "node/config/ratings.toml": "common.LoadRatingsConfig",
    "node/config/systemSmartContractsConfig.toml": "common.LoadSystemSmartContractsConfig",
    "seednode/config/p2p.toml": "common.LoadP2PConfig",
}
# The later public producer adds these two owning service readers. The
# independently supplied static receipt count selects the expanded census;
# a short or extended loader receipt cannot select its own scope.
SERVICE_MAIN_READERS = {
    "proxy/config/config.toml": "proxy/config.LoadMainConfig",
    "seednode/config/config.toml": "seednode/configreader.LoadMainConfig",
}
GAS_MEMBER = re.compile(r"node/config/gasSchedules/gasScheduleV[0-9]+\.toml")
LABEL = re.compile(r"[A-Za-z0-9_. -]{1,128}")
IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,127}")
ROLE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def field(data, name, cls):
    require(isinstance(data, dict) and type(data.get(name)) is cls,
            "invalid integrated public receipt field")
    return data[name]


def hex_field(data, name, size=64):
    value = field(data, name, str)
    require(re.fullmatch(r"[0-9a-f]{%d}" % size, value), "invalid integrated identity")
    return value


def uint(value, limit=2**64 - 1):
    require(type(value) is int and 0 <= value <= limit, "invalid unsigned observation")
    return value


def number(value):
    require((type(value) is int and -(2**64) <= value <= 2**64) or
            (type(value) is float and math.isfinite(value)), "invalid ordinary number")
    return value


def label(value):
    require(isinstance(value, str) and LABEL.fullmatch(value), "invalid public label")
    return value


def boolean(value):
    require(type(value) is bool, "invalid typed observation")
    return value


def decimal(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{1,80}", value),
            "invalid public numeric string")
    return value


def project(row, fields):
    require(isinstance(row, dict) and fields.keys() <= row.keys(), "incomplete typed observation")
    return {key: validate(row[key]) for key, validate in fields.items()}


def typed_map(value, validator):
    require(isinstance(value, dict) and value and
            all(isinstance(key, str) and IDENTIFIER.fullmatch(key) for key in value), "invalid typed field map")
    return {key: validator(item) for key, item in value.items()}


def records(value, fields):
    require(isinstance(value, list) and value, "missing typed observation rows")
    return [project(row, fields) for row in value]


def public_member(members, name):
    row = field(members, name, dict)
    return {"sha256": hex_field(row, "sha256"), "bytes": uint(row.get("bytes"))}


def role_member(argv, flag, root):
    require(argv.count(flag) == 1, "missing role public input")
    index = argv.index(flag) + 1
    require(index < len(argv), "missing role public input")
    path = PurePosixPath(argv[index])
    require(path.is_absolute() and ".." not in path.parts, "invalid role public member path")
    require(path.is_relative_to(root), "role public input outside manifest")
    return path.relative_to(root).as_posix()


def manifest_projection(manifest, declared_loader_count=None):
    require(manifest.get("schema") == MANIFEST_SCHEMA, "unsupported integrated manifest")
    node = field(manifest, "node", dict)
    frozen = field(manifest, "frozen_operator", dict)
    native = field(manifest, "native_package_identity", dict)
    members = field(manifest, "members", dict)
    require(uint(manifest.get("member_count")) == len(members), "manifest member count mismatch")
    readers = dict(READERS)
    readers.update({name: "common.LoadGasScheduleConfig" for name in members
                    if GAS_MEMBER.fullmatch(name)})
    require(any(GAS_MEMBER.fullmatch(name) for name in readers), "missing public gas members")
    if declared_loader_count is not None:
        require(type(declared_loader_count) is int and declared_loader_count in
                (len(readers), len(readers) + len(SERVICE_MAIN_READERS)),
                "unsupported declared public loader census")
        if declared_loader_count != len(readers):
            readers.update(SERVICE_MAIN_READERS)
    checked = {name: {**public_member(members, name), "loader": reader}
               for name, reader in readers.items()}
    public = {name: public_member(members, name) for name in (*readers, OVERLAY)}
    filegen = public_member(members, FILEGEN)
    require(hex_field(manifest, "overlay_sha256") == public[OVERLAY]["sha256"],
            "manifest overlay identity mismatch")
    root = PurePosixPath(field(manifest, "package_root", str))
    require(root.is_absolute() and ".." not in root.parts, "invalid manifest root")
    groups = {name: [] for name in MAINS}
    seen = set()
    for row in field(manifest, "roles", list):
        role = field(row, "id", str)
        argv = field(row, "argv", list)
        require(ROLE.fullmatch(role) and role not in seen and
                all(isinstance(item, str) for item in argv), "invalid manifest role")
        main = role_member(argv, "-config", root)
        require(main in groups and role_member(argv, "--drwa-config", root) == OVERLAY,
                "unexpected role public members")
        seen.add(role)
        groups[main].append(role)
    require(all(groups.values()), "missing main role group")
    return {
        "node": hex_field(node, "commit", 40), "node_tree": hex_field(node, "tree", 40),
        "deploy": hex_field(frozen, "canonical_deploy_commit", 40),
        "native": hex_field(native, "sha256"), "member_count": len(members),
        "groups": {name: sorted(ids) for name, ids in groups.items()}, "checked": checked,
        "public": public, "filegen": filegen,
    }


def match_static(subject, selected, static, manifest_hash):
    require(manifest_hash == static["manifest_sha256"] and subject["native"] == static["native_identity"]
            and subject["node"] == selected["node"] and subject["deploy"] == selected["builder"]
            and subject["node_tree"] == static.get("node_tree")
            and subject["member_count"] == static["member_count"]
            and sum(map(len, subject["groups"].values())) == static["role_count"],
            "integrated origin/static subject mismatch")


def round_details(value):
    raw = project(value, {"Round": decimal, "Options": lambda options: [
        label(item) for item in options] if isinstance(options, list) else None})
    require(raw["Options"] is not None, "invalid raw round options")
    return raw


def source_fields(row, public):
    """Copy only typed public fields already emitted by the native producer."""
    epochs = typed_map(field(row, "EpochActivations", dict), uint)
    flags = typed_map(field(row, "FlagActivations", dict), uint)
    flag_fields = typed_map(field(row, "FlagFields", dict), label)
    rounds = typed_map(field(row, "RoundActivations", dict), uint)
    raw = typed_map(field(row, "RawRounds", dict), round_details)
    require(flags.keys() == flag_fields.keys() and all(
        source in epochs and flags[flag] == epochs[source] for flag, source in flag_fields.items()),
        "inconsistent source field associations")
    require(raw.keys() == rounds.keys() and all(
        int(raw[key]["Round"]) == coordinate for key, coordinate in rounds.items()),
        "inconsistent round source coordinates")
    points = records(field(row, "Points", list), {
        "Epoch": uint, "Round": uint, "EpochFlags": lambda x: typed_map(x, boolean),
        "RoundFlags": lambda x: typed_map(x, boolean), "AsyncJoint": boolean,
        "DrainWindow": boolean, "EnforcementEnabled": boolean, "ProcessorV2": boolean,
    })
    require(len({(p["Epoch"], p["Round"]) for p in points}) == len(points) and
            all(p["EpochFlags"].keys() == flags.keys() and p["RoundFlags"].keys() == rounds.keys()
                for p in points), "incomplete or repeated typed observation points")
    chains = records(field(row, "ChainParameters", list), {
        **{key: uint for key in ("RoundDuration", "RoundsPerEpoch", "MinRoundsBetweenEpochs",
                                "EnableEpoch", "ShardConsensusGroupSize", "ShardMinNumNodes",
                                "MetachainConsensusGroupSize", "MetachainMinNumNodes", "Offset")},
        "Hysteresis": number, "Adaptivity": boolean,
    })
    schedules = records(field(row, "GasSchedules", list), {"StartEpoch": uint, "FileName": label})
    require(all("node/config/gasSchedules/" + s["FileName"] in public for s in schedules),
            "unbound public gas schedule")
    return {
        "enforcement_epoch": uint(row.get("EnforcementEpoch")),
        "epoch_activations": epochs, "flag_activations": flags, "flag_fields": flag_fields,
        "round_activations": rounds, "raw_rounds": raw, "typed_observations": points,
        "chain_parameters": chains, "gas_schedule_coordinates": schedules,
        "address_converter": project(field(row, "AddressConverter", dict), {
            "Length": uint, "Type": label, "SignatureLength": uint, "Hrp": label}),
        "guardian_delay": uint(row.get("GuardianDelay")),
        "crawler_count": uint(row.get("CrawlerCount")),
        "crawler_ordered_sha256": hex_field(row, "CrawlerOrderedSHA256"),
        "start_in_epoch": boolean(row.get("StartInEpoch")),
        "chain_id": label(row.get("ChainID")),
        "epoch_start": project(field(row, "EpochStart", dict), {
            "MinShuffledOutRestartThreshold": number, "MaxShuffledOutRestartThreshold": number,
            "MinNumConnectedPeersToStart": uint, "MinNumOfPeersToConsiderBlockValid": uint,
            "GenesisEpoch": uint}),
        "hasher": project(field(row, "Hasher", dict), {"Type": label}),
        "marshalizer": project(field(row, "Marshalizer", dict), {"Type": label, "SizeCheckDelta": uint}),
        "fee_source": project(field(row, "FeeSource", dict), {
            "GasPerDataByte": decimal, "MinGasPrice": decimal, "GasPriceModifier": number,
            "MaxGasPriceSetGuardian": decimal}),
    }


def reconcile(receipt, receipt_hash, manifest, manifest_hash, origin, origin_hash,
              static, selected):
    """Reconcile a direct or distinct public package; do not evaluate native predicates."""
    require(receipt.get("schema") == SCHEMA, "unsupported integrated loader receipt")
    declared_count = static.get("public_loader_count")
    require("public_loader_count" not in static or declared_count is not None,
            "invalid declared public loader census")
    subject = manifest_projection(manifest, declared_count)
    require(hex_field(receipt, "manifest_sha256") == manifest_hash
            and hex_field(receipt, "native_package_identity") == subject["native"]
            and hex_field(receipt, "node_commit", 40) == subject["node"]
            and hex_field(receipt, "node_tree", 40) == subject["node_tree"]
            and hex_field(receipt, "deploy_commit", 40) == subject["deploy"]
            and hex_field(receipt, "filegen_sha256") == subject["filegen"]["sha256"]
            and hex_field(receipt, "e05_overlay_sha256") == subject["public"][OVERLAY]["sha256"],
            "integrated receipt subject mismatch")
    same = manifest_hash == static["manifest_sha256"]
    if same:
        require(origin is None, "redundant integrated origin")
        match_static(subject, selected, static, manifest_hash)
    else:
        require(origin is not None, "distinct integrated package requires exact origin")
        original = manifest_projection(origin, declared_count)
        match_static(original, selected, static, origin_hash)
        require(subject["node"] == original["node"] and subject["node_tree"] == original["node_tree"]
                and subject["groups"] == original["groups"] and subject["public"] == original["public"]
                and subject["native"] != original["native"], "distinct public inputs do not match origin")
    checks = {}
    for row in field(receipt, "checks", list):
        name = field(row, "member", str)
        require(name in subject["checked"] and name not in checks, "unexpected public reader member")
        checks[name] = {**public_member({name: row}, name), "loader": field(row, "loader", str)}
    require(checks == subject["checked"], "integrated public member identity mismatch")
    observations = {}
    for row in field(receipt, "e05", list):
        main = field(row, "MainMember", str)
        ids = field(row, "RoleIDs", list)
        require(main in subject["groups"] and main not in observations
                and all(isinstance(role, str) for role in ids)
                and sorted(ids) == subject["groups"][main], "integrated role group mismatch")
        observations[main] = {"public_main_sha256": checks[main]["sha256"],
                              "role_count": len(ids), "role_binding_sha256": canonical_digest(sorted(ids)),
                              **source_fields(row, subject["public"])}
    require(observations.keys() == subject["groups"].keys(), "missing integrated role group")
    return {
        "receipt_sha256": receipt_hash, "manifest_sha256": manifest_hash,
        "native_identity": subject["native"], "producer_node": subject["node"],
        "producer_node_tree": subject["node_tree"], "producer_deploy": subject["deploy"],
        "filegen_sha256": subject["filegen"]["sha256"],
        "overlay_sha256": subject["public"][OVERLAY]["sha256"],
        "manifest_member_count": subject["member_count"], "checked_public_member_count": len(checks),
        "public_member_binding_sha256": canonical_digest(checks),
        "role_count": sum(map(len, subject["groups"].values())),
        "role_groups": observations,
        "origin_manifest_sha256": origin_hash, "same_static_package": same,
        "scope": "observed offline public owning-loader component only",
        "runtime_qualification": None, "source_admission": None,
    }
