"""Offline W01 association of declared native aggregate receipts, not their authority."""

import base64
import binascii
import hashlib

from w01_d16_owner_receipt import CLASSES, RETENTION_INSTALLATION_PHASE, count, field, identity, unsigned
from w01_d16_operator_handoff import SUBJECT
from w01_native_loader_receipt import canonical_digest, require


# The exact native FreshCEBDisposition fields.
FRESH_CEB_FIELDS = ("manifest_sha256", "native_package_sha256", "declared_canonical_versions",
                    "canonical_owner_roles", "replica_owner_roles", "required_roles")
FRESH_INVENTORY_SCHEMA = "drwa-d16-fresh-inventory-disposition-v2"
# The exact native FreshInventoryDisposition shapes. Rounds 22-28 emitted v1
# without authority_version_parts; Round 29 (55ee78f88bc) added the parts with
# one technical-root writer census under the same v1 name; v2 (eb36d3b7990)
# splits that census into separate writer-code and writer-installation
# censuses. None/tuple is the exact census roster of each shape.
FRESH_INVENTORY_SHAPES = {
    ("drwa-d16-fresh-inventory-disposition-v1", False): None,
    ("drwa-d16-fresh-inventory-disposition-v1", True): ("technical_root_writer_census",),
    (FRESH_INVENTORY_SCHEMA, True): ("technical_root_writer_code_census",
                                     "technical_root_writer_installation_census"),
}
AUTHORITY_COUNTS = ("programme_authority_versions", "technical_root_effectivity")
WRITER_CENSUS_FIELDS = ("command", "output_sha256", "result", "due_row")
REQUEST_FIELDS = {"operation", "expected_manifest_sha256", "expected_native_identity",
                  "manifest_bytes_base64", "observations_bytes_base64"}
FRESH_PHASES = ("pre_genesis_original_store", "pre_genesis_account")


def supplied_digest(value):
    """Decode one existing public request byte field only to compare its digest."""
    require(isinstance(value, str), "invalid D16 declared public bytes")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        require(False, "invalid D16 declared public bytes")
    return hashlib.sha256(raw).hexdigest()


def request_binding(request, request_hash, manifest, bounds, intake, phases, optional_phases=()):
    """Join existing F1 associations to the supplied request; retain digests only."""
    subject = {name: intake[name] for name in SUBJECT}
    require(identity(request, "expected_manifest_sha256") == subject["manifest_sha256"] and
            identity(request, "expected_native_identity") == subject["native_package_sha256"] and
            supplied_digest(request.get("manifest_bytes_base64")) == subject["manifest_sha256"],
            "D16 native aggregate request subject mismatch")
    declarations = {row["receipt_sha256"]: row for row in intake["declarations"]}
    native = {sha: row["observation"]["binding"]["role"] for row, sha in bounds}
    associations = {}
    for association in intake.get("operator_role_log_associations", []):
        bound = association["bound_observation_sha256"]
        payload = association["native_public_observation_sha256"]
        require(payload not in associations, "repeated D16 public observation association")
        associations[payload] = (association, native[bound], declarations[bound]["phase"])
    expected = {(row["id"], phase) for row in manifest["roles"] for phase in phases}
    optional = {(row["id"], phase) for row in manifest["roles"] for phase in optional_phases}
    seen = set()
    bindings = []
    public_receipts = set()
    for value in field(request, "observations_bytes_base64", list):
        payload = supplied_digest(value)
        require(payload in associations, "D16 aggregate public observation association unavailable")
        association, role, phase = associations[payload]
        require(association["public_role_log_receipt_reconciled"] is True,
                "D16 native aggregate requires reconciled public associations")
        coordinate = (role, phase)
        require(coordinate in expected | optional and coordinate not in seen,
                "D16 aggregate public role/phase association mismatch")
        seen.add(coordinate)
        public_receipts.add(association["public_role_log_receipt_sha256"])
        bindings.append({
            "bound_observation_sha256": association["bound_observation_sha256"],
            "handoff_sha256": association["handoff_sha256"],
            "role_binding_sha256": association["role_binding_sha256"],
            "phase": phase,
            "public_observation_sha256": payload,
        })
    require(expected <= seen and len(public_receipts) == 1,
            "D16 aggregate public association roster unavailable")
    return {"request_sha256": request_hash,
            "public_role_log_receipt_sha256": next(iter(public_receipts)),
            "declared_input_count": len(bindings),
            "declared_input_binding_sha256": canonical_digest(bindings),
            "declared_input_bindings": bindings}


def fresh_ceb(request, request_hash, result, result_hash, manifest, bounds, intake):
    """Project the existing native FreshCEBDisposition count-only declaration."""
    require(set(result) == set(FRESH_CEB_FIELDS), "invalid native fresh CEB result shape")
    binding = request_binding(request, request_hash, manifest, bounds, intake, FRESH_PHASES)
    require(identity(result, "manifest_sha256") == intake["manifest_sha256"] and
            identity(result, "native_package_sha256") == intake["native_package_sha256"],
            "D16 native aggregate result subject mismatch")
    roles = unsigned(result, "required_roles")
    require(roles == len(manifest["roles"]), "D16 native aggregate declared role census mismatch")
    return {"operation": "fresh_ceb_disposition", **binding,
            "result_sha256": result_hash,
            "declared_canonical_versions": count(field(result, "declared_canonical_versions", dict)),
            "declared_canonical_owner_roles": unsigned(result, "canonical_owner_roles"),
            "declared_replica_owner_roles": unsigned(result, "replica_owner_roles"),
            "declared_required_roles": roles,
            "native_result_request_origin_established": None,
            "authenticated_role_transport": None, "actual_owner_observations": None,
            "runtime_qualification": None, "source_admission": None,
            "qualification_claim": False}


def inventory_count(row):
    """Keep only the fixed native Count fields and preserve its availability."""
    required = {"availability", "count", "present"}
    require(set(row) in (required, required | {"reason"}), "invalid native inventory Count shape")
    if "reason" in row:
        field(row, "reason", str)
    return count(row)


def writer_census(row):
    """Keep one declared static source census verbatim; never re-run or judge it."""
    require(isinstance(row, dict) and set(row) == set(WRITER_CENSUS_FIELDS),
            "invalid native writer census shape")
    retained = {name: field(row, name, str) for name in WRITER_CENSUS_FIELDS}
    identity(row, "output_sha256")
    require(all(retained[name] for name in ("command", "result", "due_row")),
            "invalid native writer census shape")
    return retained


def authority_version_parts(result, classes, censuses):
    """Retain the declared authority parts of the exact schema shape only."""
    parts = field(result, "authority_version_parts", dict)
    require(set(parts) == set(AUTHORITY_COUNTS) | set(censuses),
            "invalid native authority version parts shape")
    # The native result copies the class Count into this part
    # (FreshInventoryFromOwners); a different value is not a native result.
    require(parts["technical_root_effectivity"] ==
            classes["authority_versions_and_threshold_effectivity"],
            "D16 technical-root effectivity part mismatch")
    retained = {name: inventory_count(field(parts, name, dict)) for name in AUTHORITY_COUNTS}
    retained.update({name: writer_census(parts[name]) for name in censuses})
    return retained


def fresh_inventory(request, request_hash, result, result_hash, manifest, bounds, intake):
    """Retain the exact native ten-class declaration without interpreting its result."""
    schema = result.get("schema") if isinstance(result, dict) else None
    shape = (schema, isinstance(result, dict) and "authority_version_parts" in result)
    require(isinstance(schema, str) and shape in FRESH_INVENTORY_SHAPES and
            set(result) == set(SUBJECT) | {"schema", "required_roles", "classes", "all_classes_declared"} |
            ({"authority_version_parts"} if shape[1] else set()),
            "invalid native fresh inventory result shape")
    binding = request_binding(request, request_hash, manifest, bounds, intake, FRESH_PHASES,
                              (RETENTION_INSTALLATION_PHASE,))
    require(all(identity(result, name, 40 if name in ("node_commit", "node_tree", "deploy_commit") else 64)
                == intake[name] for name in SUBJECT),
            "D16 native aggregate result subject mismatch")
    roles = unsigned(result, "required_roles")
    require(roles == len(manifest["roles"]), "D16 native aggregate declared role census mismatch")
    classes = field(result, "classes", dict)
    require(set(classes) == set(CLASSES), "D16 fresh inventory declared class roster mismatch")
    retained = {"operation": "fresh_inventory_disposition", **binding,
                "result_sha256": result_hash, "schema": schema,
                "declared_required_roles": roles,
                "declared_class_counts": {name: inventory_count(field(classes, name, dict)) for name in CLASSES},
                "all_classes_declared": field(result, "all_classes_declared", bool),
                "native_result_request_origin_established": None,
                "authenticated_role_transport": None, "actual_owner_observations": None,
                "runtime_qualification": None, "source_admission": None,
                "qualification_claim": False}
    censuses = FRESH_INVENTORY_SHAPES[shape]
    if censuses is not None:
        retained["declared_authority_version_parts"] = authority_version_parts(result, classes, censuses)
    return retained


def reconcile(request, request_hash, result, result_hash, manifest, bounds, intake):
    """Use only explicitly supported native result shapes, never dispatch a native operation."""
    require(set(request) == REQUEST_FIELDS, "invalid D16 native aggregate request shape")
    operation = field(request, "operation", str)
    if operation == "fresh_ceb_disposition":
        return fresh_ceb(request, request_hash, result, result_hash, manifest, bounds, intake)
    require(operation == "fresh_inventory_disposition", "unsupported D16 native aggregate receipt")
    return fresh_inventory(request, request_hash, result, result_hash, manifest, bounds, intake)
