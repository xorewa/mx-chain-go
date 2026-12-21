"""Static intake of the native D16 BoundObservation JSON contract, not its authority."""

import re

from w01_native_loader_receipt import canonical_digest, require


SCHEMA = "drwa-d16-native-owner-qualification-v1"
MANIFEST_SCHEMA = "f3-sealed-localnet-manifest-v1"
CLASSES = ("intents", "CEBs", "authority_versions_and_threshold_effectivity",
           "immutable_creation_properties", "pending_work", "restrictions", "ACKs",
           "replay", "parser_references", "continuation_entitlements")
RETENTION_INSTALLATION_PHASE = "finality_evidence_retention_installation"
PHASES = {"pre_genesis_original_store": "original_directory_entries",
          "pre_genesis_account": "account_journal_entries",
          "canonical_genesis": None, "post_startup": None, RETENTION_INSTALLATION_PHASE: None}


def field(row, name, kind):
    require(isinstance(row, dict) and type(row.get(name)) is kind,
            "invalid D16 public aggregate field")
    return row[name]


def identity(row, name, size=64):
    value = field(row, name, str)
    require(re.fullmatch(r"[0-9a-f]{%d}" % size, value), "invalid D16 public identity")
    return value


def count(row):
    """Keep declared zero distinct from unavailable; never make it an observed fact."""
    status = field(row, "availability", str)
    require(status in ("observed", "unavailable") and "count" in row and "present" in row,
            "invalid D16 count disposition")
    value, present = row["count"], row["present"]
    reason = row.get("reason")
    if status == "observed":
        require(type(value) is int and 0 <= value < 2**64 and type(present) is bool
                and present == (value != 0), "invalid declared D16 count")
    else:
        require(value is None and present is None, "unavailable D16 count must be unknown")
    require(reason is None or (isinstance(reason, str) and
            re.fullmatch(r"[a-z0-9_]{1,160}", reason)), "invalid D16 reason code")
    return {"availability": status, "declared_count": value, "declared_present": present,
            "reason": reason}



def class_scopes(observation):
    """Project optional native owner-scope counts without merging scopes or class totals."""
    if "class_scopes" not in observation:
        return None
    result = []
    seen = set()
    for row in field(observation, "class_scopes", list):
        class_id = field(row, "class_id", str)
        require(class_id in CLASSES, "unknown D16 declared scope class")
        metadata = {name: field(row, name, str) for name in
                    ("native_owner", "scope", "count_unit", "root_field", "basis")}
        require(all(re.fullmatch(r"[A-Za-z0-9_]{1,160}", value) for value in metadata.values()),
                "invalid D16 declared scope label")
        shard = field(row, "shard_id", int)
        require(0 <= shard < 2**32, "invalid D16 declared scope shard")
        complete = field(row, "scope_complete", bool)
        identity_key = (class_id, metadata["native_owner"], metadata["scope"], shard,
                        metadata["root_field"], metadata["count_unit"])
        require(identity_key not in seen, "repeated D16 declared scope")
        seen.add(identity_key)
        result.append({"class_id": class_id, **metadata, "shard_id": shard,
                       "declared_scope_complete": complete,
                       "declared_observation": count(field(row, "observation", dict))})
    return result


def unsigned(row, name, bits=64):
    value = field(row, name, int)
    require(0 <= value < 2**bits, "invalid D16 declared unsigned field")
    return value


def nullable(row, name, kind):
    require(name in row, "missing D16 nullable field")
    if row[name] is None:
        return None
    return unsigned(row, name) if kind is int else field(row, name, kind)


def minimum_genesis(row):
    """Project the declared public canonical metachain owner values only."""
    budget = None
    if "budget_limits" in row:
        limits = field(row, "budget_limits", dict)
        budget = {name: unsigned(limits, name) for name in
                  ("records", "retained_bytes", "new_records_per_epoch")}
        budget["matches_selection"] = field(limits, "matches_selection", bool)
    return {"profile_sha256": identity(row, "profile_sha256"),
            "release_sha256": identity(row, "release_sha256"),
            "max_ever_regulated_tokens": unsigned(row, "max_ever_regulated_tokens"),
            "registry_proof_bytes": unsigned(row, "registry_proof_bytes"),
            "public_operands_match": field(row, "public_operands_match", bool),
            "action_class_count": nullable(row, "action_class_count", int),
            "action_classes_match": nullable(row, "action_classes_match", bool),
            "reserved_manager_verified": nullable(row, "reserved_manager_verified", bool),
            "budget_limits": budget}


def effective_activation(row):
    """Keep loaded configuration declarations distinct from executed coordinates."""
    flags = []
    for flag in field(row, "relay_flags", list):
        labels = {name: field(flag, name, str) for name in ("name", "config_field")}
        require(all(re.fullmatch(r"[A-Za-z0-9_]{1,160}", label) for label in labels.values()),
                "invalid D16 declared configuration label")
        flags.append({**labels,
                      "activation_epoch": unsigned(flag, "activation_epoch", 32),
                      "enabled_at_enforcement": field(flag, "enabled_at_enforcement", bool)})
    return {**{name: unsigned(row, name, 32) for name in
               ("enforcement_epoch", "supernova_epoch", "sc_processor_v2_epoch")},
            "supernova_round": unsigned(row, "supernova_round"),
            **{name: field(row, name, bool) for name in
               ("relayed_v3_selected", "joint_predicate_at_coordinate", "consumer_accepts_coordinate",
                "processor_v1_supported", "sc_processor_v2_at_enforcement")},
            "relay_flags": flags,
            "header_time_owner_predicate": nullable(row, "header_time_owner_predicate", bool)}


REPLAY_ARCHIVE_OBSERVED = ("DRWAReplayHistory", "nativeDRWAReplayHistory", "observed_owner")
REPLAY_ARCHIVE_DISPOSITIONS = ("observed_empty_replay_archive_scope", "observed_nonempty_replay_archive_scope")


def original_source_kind(value):
    # UnitType.String also renders unrecognised native units as "unknown type N".
    require(isinstance(value, str) and
            re.fullmatch(r"(?:[A-Za-z0-9_]{1,160}|unknown type [0-9]{1,3})", value),
            "invalid D16 original source-kind label")
    return value


def original_ownership(row):
    """Retain native public origin relationships as declarations, never as class counts."""
    origin_rows = []
    for origin in field(row, "origins", list):
        unit = original_source_kind(field(origin, "unit_kind", str))
        owner = field(origin, "native_owner", str)
        require(re.fullmatch(r"[A-Za-z0-9_]{1,160}", owner),
                "invalid D16 original native-owner label")
        applicability = field(origin, "applicability", str)
        disposition = field(origin, "disposition", str)
        relationship = field(origin, "class_relationship_disposition", str)
        # The replay-archive dispositions are emitted only by the native
        # DRWAReplayHistory owner after its own original-phase scan
        # (factory/processing/drwaOriginalOwnershipQualification.go, Round 50).
        archive = (unit, owner, applicability) == REPLAY_ARCHIVE_OBSERVED
        require(applicability in ("observed_owner", "constructed_storage", "configured_original_database",
                                  "not_applicable", "unknown", "configured_owner") and
                (disposition in ("unknown", "observed_empty_native_account_scope",
                                 "observed_empty_original_store_scope", "source_explicit_not_applicable") or
                 archive and disposition in REPLAY_ARCHIVE_DISPOSITIONS) and
                relationship in ("unknown", "source_mapped_scopes"),
                "invalid D16 original origin declaration")
        classes = field(origin, "class_ids", list)
        require(all(class_id in CLASSES for class_id in classes), "unknown D16 original origin class")
        origin_rows.append({"unit_kind": unit, "native_owner": owner,
                            "applicability": applicability, "disposition": disposition,
                            "class_ids": list(classes), "class_relationship_disposition": relationship})
    class_rows = []
    for relation in field(row, "classes", list):
        class_id = field(relation, "class_id", str)
        disposition = field(relation, "disposition", str)
        require(class_id in CLASSES and disposition in ("unknown", "existing_native_empty_class_declaration"),
                "invalid D16 original class declaration")
        item = {"class_id": class_id,
                "source_kinds": [original_source_kind(value) for value in field(relation, "source_kinds", list)],
                "disposition": disposition}
        if "reason" in relation:
            reason = field(relation, "reason", str)
            require(re.fullmatch(r"[a-z0-9_]{1,160}", reason), "invalid D16 original class reason code")
            item["reason"] = reason
        class_rows.append(item)
    class_ids = [item["class_id"] for item in class_rows]
    require(len(class_ids) == len(CLASSES) and set(class_ids) == set(CLASSES),
            "D16 original declared class roster mismatch")
    return {"shard_id": unsigned(row, "shard_id", 32),
            **{name: field(row, name, bool) for name in
               ("original_store_observed_empty", "account_root_observed_empty", "native_storage_roster_observed")},
            "origins": origin_rows, "classes": class_rows}


def additional_declarations(observation, phase, scopes):
    """Retain only the additive native public fields at their declared owner phases."""
    result = {}
    if "original_ownership" in observation:
        require(phase == "pre_genesis_account", "invalid D16 original ownership phase")
        result["declared_original_ownership"] = original_ownership(field(observation, "original_ownership", dict))
    if "minimum_genesis" in observation:
        require(phase == "canonical_genesis", "invalid D16 minimum genesis phase")
        result["declared_minimum_genesis"] = minimum_genesis(field(observation, "minimum_genesis", dict))
    if "effective_activation" in observation:
        require(phase == "pre_genesis_account", "invalid D16 effective configuration phase")
        result["declared_effective_activation"] = effective_activation(
            field(observation, "effective_activation", dict))
    if "retention_installation" in observation:
        require(phase == RETENTION_INSTALLATION_PHASE, "invalid D16 retention installation phase")
        installation = field(observation, "retention_installation", dict)
        require(installation == {"unit_kind": "DRWAFinalityEvidenceRetentionUnit",
                                 "native_owner": "nativeFinalityEvidenceRetention",
                                 "placement": "configured_original_database"}
                and "retention_snapshot_sha256" in observation,
                "invalid D16 retention installation declaration")
        result["declared_retention_installation"] = installation
    if "retention_snapshot_sha256" in observation:
        require(phase == "post_startup" or (phase == RETENTION_INSTALLATION_PHASE
                and "declared_retention_installation" in result), "invalid D16 retention snapshot phase")
        root = field(observation, "retention_snapshot_sha256", dict)
        require(root.get("encoding") == "hex32", "invalid D16 retention digest encoding")
        require(scopes is not None and any(
            scope["class_id"] == "ACKs" and scope["native_owner"] == "drwaFinalityEvidenceRetention"
            and scope["scope"] == "native_retained_registration_ACK_references"
            and scope["count_unit"] == "distinct_registration_references"
            and scope["root_field"] == "retention_snapshot_sha256"
            and scope["basis"] == "durable_native_retention_envelope" for scope in scopes),
            "D16 retention digest lacks declared native scope")
        result["declared_retention_snapshot_sha256"] = {"hex": identity(root, "hex"), "encoding": "hex32"}
    return result


def manifest_subject(manifest, manifest_hash, static, selected):
    """Check the supplied public metadata against the existing W01 static subject."""
    require(manifest.get("schema") == MANIFEST_SCHEMA, "unsupported D16 manifest")
    node = field(manifest, "node", dict)
    deploy = field(manifest, "frozen_operator", dict)
    native = field(manifest, "native_package_identity", dict)
    roles = field(manifest, "roles", list)
    members = field(manifest, "members", dict)
    role_ids = [field(row, "id", str) for row in roles]
    subject = {"manifest_sha256": manifest_hash,
               "native_package_sha256": identity(native, "sha256"),
               "node_commit": identity(node, "commit", 40),
               "node_tree": identity(node, "tree", 40),
               "deploy_commit": identity(deploy, "canonical_deploy_commit", 40)}
    require(subject == {"manifest_sha256": static["manifest_sha256"],
                        "native_package_sha256": static["native_identity"],
                        "node_commit": selected["node"], "node_tree": static.get("node_tree"),
                        "deploy_commit": selected["builder"]}, "D16 static subject mismatch")
    require(len(role_ids) == len(set(role_ids)) == static["role_count"] and
            len(members) == field(manifest, "member_count", int) == static["member_count"],
            "D16 manifest census mismatch")
    return subject, role_ids, members


def role_binding(observation, roles, members):
    """Mechanically compare BindManifest's public fields; not a call or substitute for it."""
    binding = field(observation, "binding", dict)
    role = field(binding, "role", str)
    require(re.fullmatch(r"(?:validator|observer)[0-9]{1,6}", role) and role in roles,
            "D16 role outside manifest")
    main = "config_observer.toml" if role.startswith("observer") else "config_validator.toml"
    keys = {"startup_record_sha256": "node/config/drwa-startup-record.json",
            "main_config_sha256": "node/config/" + main, "release_binary_sha256": "node/node"}
    projection = {"role": role}
    for name, member_name in keys.items():
        observed = identity(binding, name)
        member = field(members, member_name, dict)
        require(field(member, "bytes", int) > 0 and identity(member, "sha256") == observed,
                "D16 declared role member mismatch")
        projection[name] = observed
    return role, projection


def reconcile(manifest, manifest_hash, receipts, static, selected, outcome=None, outcome_hash=None):
    """Retain typed declarations without treating supplied bytes as native observations."""
    subject, roles, members = manifest_subject(manifest, manifest_hash, static, selected)
    result = []
    seen = set()
    for row, receipt_hash in receipts:
        require(all(row.get(name) == value for name, value in subject.items()),
                "D16 declared source subject mismatch")
        observation = field(row, "observation", dict)
        require(observation.get("schema") == SCHEMA, "unsupported D16 observation schema")
        phase = field(observation, "phase", str)
        timestamp = field(observation, "observed_unix_ms", int)
        require(phase in PHASES and 0 < timestamp < 2**63, "invalid D16 declared coordinate")
        role, binding = role_binding(observation, roles, members)
        coordinate = (role, phase, timestamp)
        require(coordinate not in seen, "repeated D16 declared coordinate")
        seen.add(coordinate)
        classes = field(observation, "classes", dict)
        require(set(classes) == set(CLASSES), "D16 declared class roster mismatch")
        phase_count = PHASES[phase]
        aggregates = {phase_count: count(field(observation, phase_count, dict))} if phase_count else {}
        # The existing operator receipt identifies published role logs, not the
        # association of these independently supplied bytes with those logs.
        published = None if outcome is None else role in outcome["role_log_sha256"]
        role_log_binding = canonical_digest(outcome["role_log_sha256"][role]) if published else None
        scopes = class_scopes(observation)
        result.append({"receipt_sha256": receipt_hash, "phase": phase,
                       "declared_observed_unix_ms": timestamp,
                       "role_binding_sha256": canonical_digest(binding),
                       "startup_record_sha256": binding["startup_record_sha256"],
                       "main_config_sha256": binding["main_config_sha256"],
                       "release_binary_sha256": binding["release_binary_sha256"],
                       "declared_class_counts": {name: count(classes[name]) for name in CLASSES},
                       "declared_class_scopes": scopes,
                       **additional_declarations(observation, phase, scopes),
                       "declared_phase_aggregates": aggregates,
                       "operator_public_role_receipt_present": published,
                       "operator_public_role_receipt_hashlist_sha256": role_log_binding})
    return {**subject, "scope": "unqualified static intake of independently supplied native contract bytes",
            "receipt_count": len(result), "declarations": result,
            "operator_public_outcome_receipt_sha256": outcome_hash,
            "authenticated_role_transport": None, "native_binder_execution": None,
            "qualification_build_execution": None, "actual_owner_observations": None,
            "runtime_qualification": None, "source_admission": None}
