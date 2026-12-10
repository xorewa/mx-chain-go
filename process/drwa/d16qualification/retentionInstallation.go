package d16qualification

import (
	"crypto/sha256"
	"encoding/hex"
)

const RetentionInstallationPhase = "finality_evidence_retention_installation"
const retentionUnitKind = "DRWAFinalityEvidenceRetentionUnit"
const retentionOwner = "nativeFinalityEvidenceRetention"

// RetentionInstallationDeclaration identifies the diagnostic observation at
// the later native install boundary. It exposes no paths, keys or records.
type RetentionInstallationDeclaration struct {
	UnitKind  string `json:"unit_kind"`
	Owner     string `json:"native_owner"`
	Placement string `json:"placement"`
}

func RetentionInstallation(binding Binding, at ObservationInstant, unitKind string, evidence *RetainedACKEvidence) Observation {
	o := base(binding, RetentionInstallationPhase, at)
	if evidence != nil {
		o.RetentionInstallation = &RetentionInstallationDeclaration{
			UnitKind: unitKind, Owner: retentionOwner, Placement: "configured_original_database",
		}
		o.RetentionSnapshotSHA256 = evidence.Snapshot
		o.ClassScopes = []ClassScopeCount{evidence.Scope}
	}
	return o
}

func sameDeferredRetentionOrigin(origin OriginalOriginDisposition) bool {
	return origin.Owner == retentionOwner &&
		origin.Applicability == "unknown" && origin.Disposition == "unknown" &&
		len(origin.ClassIDs) == 1 && origin.ClassIDs[0] == "ACKs"
}

// The later receipt is matched to the same original runner and shard. The
// durable envelope must actually be empty at successful fresh installation;
// a later zero reference count alone cannot establish its construction.
func freshRetentionInstallation(pair freshOwnerRolePair, shard uint32) bool {
	o := pair.retention
	if o == nil || pair.account == nil || o.Binding != pair.account.Binding ||
		o.Phase != RetentionInstallationPhase || o.ObservedUnixMS < pair.account.ObservedUnixMS {
		return false
	}
	d := o.RetentionInstallation
	if d == nil || d.UnitKind != retentionUnitKind || d.Owner != retentionOwner ||
		d.Placement != "configured_original_database" {
		return false
	}
	empty := sha256.Sum256([]byte("[]"))
	snapshot := o.RetentionSnapshotSHA256
	if snapshot == nil || snapshot.Encoding != "hex32" || snapshot.Hex == nil ||
		*snapshot.Hex != hex.EncodeToString(empty[:]) {
		return false
	}
	expected := ObservedScope("ACKs", "drwaFinalityEvidenceRetention",
		"native_retained_registration_ACK_references", "distinct_registration_references",
		shard, "retention_snapshot_sha256", "durable_native_retention_envelope", 0)
	return len(o.ClassScopes) == 1 && sameFreshScope(o.ClassScopes[0], expected)
}
