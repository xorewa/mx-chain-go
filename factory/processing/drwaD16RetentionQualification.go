package processing

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
)

// qualificationRetainedACKs counts the original owner's complete bounded
// registration-reference set using its existing deduplication semantics. It
// binds to the exact canonical durable envelope retained by this owner after
// a successful persist/decode; this digest is NOT a blockchain trie root.
// No raw envelope or private reference leaves the owner.
func (p *drwaFinalityEvidenceRetention) qualificationRetainedACKs(shard uint32) *d16qualification.RetainedACKEvidence {
	if p == nil {
		return nil
	}
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.entries == nil {
		return nil
	}
	refs, err := p.registrationAckReferencesLocked()
	if err != nil {
		return nil
	}
	raw, err := json.Marshal(p.entries)
	if err != nil || len(raw) > p.maxBytes {
		return nil
	}
	return &d16qualification.RetainedACKEvidence{
		Snapshot: d16qualification.RetentionSnapshotDigest(sha256.Sum256(raw)),
		Scope: d16qualification.ObservedScope("ACKs", "drwaFinalityEvidenceRetention",
			"native_retained_registration_ACK_references", "distinct_registration_references",
			shard, "retention_snapshot_sha256", "durable_native_retention_envelope", uint64(len(refs))),
	}
}

// D16RetainedACKEvidence supplies only count/digest information to the
// existing qualification-only startup owner. Ordinary builds do not call it
// or retain the owner pointer for this purpose.
func (m *managedProcessComponents) D16RetainedACKEvidence() *d16qualification.RetainedACKEvidence {
	m.mutProcessComponents.RLock()
	defer m.mutProcessComponents.RUnlock()
	if m.processComponents == nil || m.processComponents.shardCoordinator == nil {
		return nil
	}
	return m.processComponents.drwaQualificationRetention.qualificationRetainedACKs(m.processComponents.shardCoordinator.SelfId())
}
