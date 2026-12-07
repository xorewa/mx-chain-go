"""Join F1's public-only operator handoff to W01's accepted native declarations."""

from w01_d16_owner_receipt import field, identity
from w01_native_loader_receipt import canonical_digest, require


SCHEMA = "drwa-d16-operator-role-log-handoff-v1"
SCOPE = "PUBLIC-AGGREGATE-ASSOCIATION-ONLY"
SUBJECT = ("manifest_sha256", "native_package_sha256", "node_commit", "node_tree", "deploy_commit")
DIGESTS = ("publisher_grant_sha256", "public_role_log_receipt_sha256",
           "declared_role_log_sha256", "native_public_observation_sha256", "bound_observation_sha256")
DISPOSITIONS = ("native_grant_acceptance_established", "aggregate_output_origin_established",
                "qualification_claim")


def public_log_inventory(receipt, subject, roles):
    """Read only the existing F1 public digest inventory, not role logs."""
    sources = field(receipt, "sources", dict)
    require(receipt.get("manifest_sha256") == subject["manifest_sha256"] and
            receipt.get("native_identity") == subject["native_package_sha256"] and
            sources.get("node") == subject["node_commit"] and
            sources.get("builder") == subject["deploy_commit"], "D16 public log subject mismatch")
    inventory = field(receipt, "role_log_sha256", dict)
    require(field(receipt, "issued_role_count", int) == len(inventory) and
            set(inventory) <= roles, "D16 public log roster mismatch")
    return inventory


def reconcile(manifest, bounds, intake, handoffs, public_receipts):
    """Preserve the producer's declared association; never establish native origin."""
    subject = {name: intake[name] for name in SUBJECT}
    roles = {row["id"] for row in manifest["roles"]}
    declarations = {row["receipt_sha256"]: row for row in intake["declarations"]}
    native = {sha: row["observation"]["binding"]["role"] for row, sha in bounds}
    inventories = {sha: public_log_inventory(row, subject, roles) for row, sha in public_receipts}
    seen = set()
    associations = []
    for row, sha in handoffs:
        require(row.get("schema") == SCHEMA and row.get("scope") == SCOPE and
                all(row.get(name) == value for name, value in subject.items()),
                "D16 operator association subject mismatch")
        require(all(row.get(name) is False for name in DISPOSITIONS),
                "D16 operator association is not a qualification claim")
        digests = {name: identity(row, name) for name in DIGESTS}
        bound = digests["bound_observation_sha256"]
        role = field(row, "role", str)
        require(bound in declarations and native[bound] == role and bound not in seen,
                "D16 operator association does not match a unique received bound declaration")
        seen.add(bound)
        selection = field(row, "role_log_selection", dict)
        require(selection.get("sink") == "native-role-file-logger" and
                selection.get("selected_role_log_leaf") == "node_working_dirs/" + role + "/logs",
                "D16 declared role log selection mismatch")
        inventory = inventories.get(digests["public_role_log_receipt_sha256"])
        reconciled = None
        if inventory is not None:
            require(isinstance(inventory.get(role), list) and
                    digests["declared_role_log_sha256"] in inventory[role],
                    "D16 public log digest association mismatch")
            reconciled = True
        associations.append({"handoff_sha256": sha, "scope": SCOPE, **digests,
                             "role_binding_sha256": declarations[bound]["role_binding_sha256"],
                             "role_log_selection_sha256": canonical_digest(selection),
                             "public_role_log_receipt_reconciled": reconciled,
                             "native_public_observation_independently_verified": None,
                             **{name: False for name in DISPOSITIONS},
                             "authenticated_role_transport": None, "actual_output": None})
    return associations
