package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/dataRetriever"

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

// qualificationRetentionInstallation is the immediate post-success read of the
// fresh native installer, before other consumers are constructed. The actual
// installed unit must be the exact owner's store and its durable envelope must
// agree with the empty initialization. No new reader or storage is installed.
func qualificationRetentionInstallation(service dataRetriever.StorageService, owner *drwaFinalityEvidenceRetention, shard uint32) *d16qualification.RetainedACKEvidence {
	if check.IfNil(service) || owner == nil {
		return nil
	}
	store, err := service.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
	if err != nil || check.IfNil(store) || store != owner.store {
		return nil
	}
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.failure != nil || owner.entries == nil || len(owner.entries) != 0 {
		return nil
	}
	raw, err := store.Get([]byte(finalityRetentionKey))
	if err != nil || !bytes.Equal(raw, []byte("[]")) {
		return nil
	}
	return &d16qualification.RetainedACKEvidence{
		Snapshot: d16qualification.RetentionSnapshotDigest(sha256.Sum256(raw)),
		Scope: d16qualification.ObservedScope("ACKs", "drwaFinalityEvidenceRetention",
			"native_retained_registration_ACK_references", "distinct_registration_references",
			shard, "retention_snapshot_sha256", "durable_native_retention_envelope", 0),
	}
}

// Called only by newDRWAFinalityImport immediately after the successful fresh
// openDRWAFinalityEvidenceRetention with the admitted OriginalDatabasePath.
// The original acquisition binding remains required; the later phase is not
// relabelled as a pre-genesis observation.
func (pcf *processComponentsFactory) observeD16RetentionInstallation(service dataRetriever.StorageService, owner *drwaFinalityEvidenceRetention, shard uint32) {
	pcf.d16QualificationTransport.CaptureDiagnostic(func(at d16qualification.ObservationInstant) {
		binding, ok := d16qualification.NativeBinding(pcf.drwaInitialProgrammeStartup, pcf.flagsConfig.WorkingDir)
		if !ok || !pcf.d16QualificationTransport.OriginalStoreEmptyFor(binding, at.UnixMilli()) {
			return
		}
		evidence := qualificationRetentionInstallation(service, owner, shard)
		pcf.d16QualificationTransport.Observe(d16qualification.RetentionInstallation(binding, at,
			dataRetriever.DRWAFinalityEvidenceRetentionUnit.String(), evidence))
	})
}
