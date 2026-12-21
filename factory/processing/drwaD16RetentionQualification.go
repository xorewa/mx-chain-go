package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"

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
	if err != nil {
		return nil
	}
	if p.window == nil {
		if len(raw) > p.maxBytes {
			return nil
		}
	} else if !qualificationNativeJournalAgrees(p.window, p.entries) {
		// EXT-6: with the separate native history installed the durable
		// pins are its journal keys, not the 8 KiB frame, so the frame bound
		// does not apply. The complete in-memory set is reported only while
		// it agrees with both durable partitions.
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
//
// EXT-6: registration ACK holds and the other journal pins can also live in
// the separate native history (DRWANativeCertificateHistory under the same
// original database root). This read precedes that history's installation,
// so the zero also requires its directory to be absent (a fresh
// installation then creates it empty and refuses an existing one). An owner
// whose history is already installed is past this boundary: no receipt.
func qualificationRetentionInstallation(service dataRetriever.StorageService, owner *drwaFinalityEvidenceRetention, shard uint32, originalDatabasePath string) *d16qualification.RetainedACKEvidence {
	if check.IfNil(service) || owner == nil {
		return nil
	}
	store, err := service.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
	if err != nil || check.IfNil(store) || store != owner.store {
		return nil
	}
	owner.mut.Lock()
	defer owner.mut.Unlock()
	if owner.failure != nil || owner.entries == nil || len(owner.entries) != 0 ||
		owner.window != nil || !qualificationNativeHistoryAbsent(originalDatabasePath) {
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
		evidence := qualificationRetentionInstallation(service, owner, shard, pcf.drwaInitialProgrammeStartup.OriginalDatabasePath)
		pcf.d16QualificationTransport.Observe(d16qualification.RetentionInstallation(binding, at,
			dataRetriever.DRWAFinalityEvidenceRetentionUnit.String(), evidence))
	})
}

// qualificationNativeHistoryAbsent reads, without creating it, whether the
// separate native history directory exists under the original database root.
func qualificationNativeHistoryAbsent(originalDatabasePath string) bool {
	if !filepath.IsAbs(originalDatabasePath) {
		return false
	}
	_, err := os.Lstat(filepath.Join(originalDatabasePath, nativeWindowDirectory))
	return os.IsNotExist(err)
}

// qualificationNativeJournalAgrees reads both durable journal partitions of
// the installed native history and requires them to hold exactly the owner's
// pin set: an ACK-partition key for every pin with registration references
// or an anchor, a shared-partition key for every pin with another consumer,
// and no other journal key.
func qualificationNativeJournalAgrees(history *nativeWindowStore, entries []finalityEvidencePin) bool {
	stored, err := history.readJournal()
	if err != nil {
		return false
	}
	expected, err := nativeJournalParts(entries)
	if err != nil || len(expected) != len(stored) {
		return false
	}
	for _, item := range stored {
		part, found := expected[string(item.key)]
		if _, ok := history.journalKeyClass(item.key); !ok || !found || !bytes.Equal(item.value, part.value()) {
			return false
		}
	}
	return true
}
