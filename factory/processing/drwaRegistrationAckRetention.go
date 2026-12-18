package processing

import (
	"bytes"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// The existing native user-account trie record class is held only by the
// registration-specific journal. The generic writer/reader contract is unchanged.
func registrationRetentionUnit(unit dataRetriever.UnitType) bool {
	return finalityRetentionUnit(unit) || unit == dataRetriever.UserAccountsUnit
}

func finalityContainsConsumer(consumers [][]byte, consumer []byte) bool {
	at := sort.Search(len(consumers), func(i int) bool { return bytes.Compare(consumers[i], consumer) >= 0 })
	return at < len(consumers) && bytes.Equal(consumers[at], consumer)
}

func finalityRegistrationCompare(a, b drwa.RegistrationAckReferenceSnapshot) int {
	if cmp := bytes.Compare(a.Consumer, b.Consumer); cmp != 0 {
		return cmp
	}
	return bytes.Compare(a.Outcome, b.Outcome)
}

func sameRegistrationOwner(a, b drwa.RegistrationAckReferenceSnapshot) bool {
	return bytes.Equal(a.Consumer, b.Consumer) && bytes.Equal(a.Token, b.Token) &&
		bytes.Equal(a.Effect, b.Effect) && a.Leg == b.Leg && a.Shard == b.Shard
}

func (p *drwaFinalityEvidenceRetention) validRegistrationReference(ref drwa.RegistrationAckReferenceSnapshot) bool {
	return len(ref.Consumer) == p.hashBytes && len(ref.Effect) == p.hashBytes &&
		len(ref.Outcome) == p.hashBytes && !bytes.Equal(ref.Outcome, make([]byte, p.hashBytes)) && len(ref.Token) > 0 && len(ref.Token) <= p.maxBytes &&
		ref.Shard == ref.Leg
}

func registrationPinPosition(entries []finalityEvidencePin, unit dataRetriever.UnitType, hash []byte) (int, bool) {
	key := finalityEvidencePin{Unit: unit, Hash: hash}
	i := sort.Search(len(entries), func(i int) bool { return finalityPinCompare(entries[i], key) >= 0 })
	return i, i < len(entries) && finalityPinCompare(entries[i], key) == 0
}

// retainRegistrationAck atomically records the complete selected native
// record set with its existing LEG identity. It cannot publish a partial set.
func (p *drwaFinalityEvidenceRetention) retainRegistrationAck(ref drwa.RegistrationAckReferenceSnapshot, records []drwa.RegistrationAckRecordSnapshot) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if !p.validRegistrationReference(ref) || len(records) == 0 || len(records) > p.maxEntries {
		return drwa.ErrFinalityImport
	}
	// A LEG identity cannot be repurposed, even when it already has a
	// different currently verified source result selected before final ACK.
	for _, entry := range p.entries {
		owned := false
		for _, old := range entry.Registration {
			if bytes.Equal(old.Consumer, ref.Consumer) {
				if !sameRegistrationOwner(old, ref) {
					return drwa.ErrFinalityImport
				}
				owned = true
			}
		}
		if finalityContainsConsumer(entry.Consumers, ref.Consumer) != owned {
			return drwa.ErrFinalityImport
		}
	}
	entries := append([]finalityEvidencePin{}, p.entries...)
	changed := false
	for _, record := range records {
		if !registrationRetentionUnit(record.Unit) || len(record.Hash) != p.hashBytes || len(record.Record) == 0 || len(record.Record) > p.maxBytes {
			return drwa.ErrFinalityImport
		}
		i, found := registrationPinPosition(entries, record.Unit, record.Hash)
		if !found {
			if len(entries) == p.maxEntries {
				return drwa.ErrFinalityImport
			}
			entries = append(entries, finalityEvidencePin{})
			copy(entries[i+1:], entries[i:])
			entries[i] = finalityEvidencePin{Unit: record.Unit, Hash: bytes.Clone(record.Hash), Epoch: record.Epoch, Record: bytes.Clone(record.Record)}
			changed = true
		} else if (record.Unit == dataRetriever.ExecutionResultsUnit && record.Epoch != entries[i].Epoch) || !sameNativeRecord(p.marshaller, record.Unit, entries[i].Record, record.Record) {
			return drwa.ErrFinalityImport
		}
		entry := entries[i]
		hasRegistration := false
		for _, old := range entry.Registration {
			if bytes.Equal(old.Consumer, ref.Consumer) {
				hasRegistration = true
			}
		}
		hasConsumer := finalityContainsConsumer(entry.Consumers, ref.Consumer)
		if hasConsumer != hasRegistration {
			// Never take ownership of another existing generic reference.
			return drwa.ErrFinalityImport
		}
		if !hasConsumer {
			refs := append([][]byte{}, entry.Consumers...)
			j := sort.Search(len(refs), func(i int) bool { return bytes.Compare(refs[i], ref.Consumer) >= 0 })
			refs = append(refs, nil)
			copy(refs[j+1:], refs[j:])
			refs[j] = bytes.Clone(ref.Consumer)
			entry.Consumers = refs
			changed = true
		}
		meta := append([]drwa.RegistrationAckReferenceSnapshot{}, entry.Registration...)
		j := sort.Search(len(meta), func(i int) bool { return finalityRegistrationCompare(meta[i], ref) >= 0 })
		if j == len(meta) || finalityRegistrationCompare(meta[j], ref) != 0 {
			meta = append(meta, drwa.RegistrationAckReferenceSnapshot{})
			copy(meta[j+1:], meta[j:])
			meta[j] = cloneRegistrationRef(ref)
			entry.Registration = meta
			changed = true
		}
		entries[i] = entry
	}
	if !changed {
		return nil
	}
	return p.persist(entries)
}

func cloneRegistrationRef(ref drwa.RegistrationAckReferenceSnapshot) drwa.RegistrationAckReferenceSnapshot {
	ref.Consumer, ref.Token, ref.Effect, ref.Outcome = bytes.Clone(ref.Consumer), bytes.Clone(ref.Token), bytes.Clone(ref.Effect), bytes.Clone(ref.Outcome)
	return ref
}

// registrationAckReferences exposes only detached bounded local metadata to
// the actual native finalized completion owner.
func (p *drwaFinalityEvidenceRetention) registrationAckReferences() ([]drwa.RegistrationAckReferenceSnapshot, error) {
	p.mut.Lock()
	defer p.mut.Unlock()
	return p.registrationAckReferencesLocked()
}

// registrationAckReferencesLocked is the single existing deduplication
// semantics for the original retention owner's complete register.
func (p *drwaFinalityEvidenceRetention) registrationAckReferencesLocked() ([]drwa.RegistrationAckReferenceSnapshot, error) {
	if p.failure != nil {
		return nil, p.failure
	}
	var out []drwa.RegistrationAckReferenceSnapshot
	for _, entry := range p.entries {
		for _, ref := range entry.Registration {
			i := sort.Search(len(out), func(i int) bool { return finalityRegistrationCompare(out[i], ref) >= 0 })
			if i < len(out) && finalityRegistrationCompare(out[i], ref) == 0 {
				if !sameRegistrationOwner(out[i], ref) {
					return nil, drwa.ErrFinalityImport
				}
				continue
			}
			out = append(out, drwa.RegistrationAckReferenceSnapshot{})
			copy(out[i+1:], out[i:])
			out[i] = cloneRegistrationRef(ref)
		}
	}
	return out, nil
}

// releaseRegistrationAck removes only the exact LEG's own pins after an
// existing finalized outcome matches one of that LEG's verified acquisitions.
// Other consumers of a native record remain pinned.
func (p *drwaFinalityEvidenceRetention) releaseRegistrationAck(consumer, outcome []byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if len(consumer) != p.hashBytes || len(outcome) != p.hashBytes {
		return drwa.ErrFinalityImport
	}
	matched := false
	entries := make([]finalityEvidencePin, 0, len(p.entries))
	for _, entry := range p.entries {
		meta := make([]drwa.RegistrationAckReferenceSnapshot, 0, len(entry.Registration))
		owned := false
		for _, ref := range entry.Registration {
			if bytes.Equal(ref.Consumer, consumer) {
				owned = true
				matched = matched || bytes.Equal(ref.Outcome, outcome)
				continue
			}
			meta = append(meta, ref)
		}
		if owned {
			if !finalityContainsConsumer(entry.Consumers, consumer) {
				return drwa.ErrFinalityImport
			}
			refs := make([][]byte, 0, len(entry.Consumers)-1)
			for _, ref := range entry.Consumers {
				if !bytes.Equal(ref, consumer) {
					refs = append(refs, ref)
				}
			}
			entry.Consumers, entry.Registration = refs, meta
		}
		if len(entry.Consumers) != 0 || entry.Anchor != nil {
			entries = append(entries, entry)
		}
	}
	if !matched {
		return drwa.ErrFinalityImport
	}
	return p.persist(entries)
}

// RetainRegistrationAck admits only an opaque verified native selection from
// the original service, then checks every writer record before atomic storage.
func (e *drwaFinalityEvidence) RetainRegistrationAck(selection *drwa.RegistrationAckRetainedSelection) error {
	if e == nil || e.retention == nil {
		return drwa.ErrFinalityImport
	}
	ref, records := selection.Snapshot()
	if !e.retention.validRegistrationReference(ref) || len(records) == 0 {
		return drwa.ErrFinalityImport
	}
	if e.registrationApplicationShard != nil && ref.Shard != *e.registrationApplicationShard {
		return drwa.ErrFinalityImport
	}
	for i, record := range records {
		if record.Unit == dataRetriever.UserAccountsUnit {
			// These are the native content-addressed node bytes verified by
			// the opaque current-registration source owner, not a new proof
			// codec or an ordinary writer input.
			if record.Shard != ref.Shard || check.IfNil(e.hasher) || len(record.Record) == 0 ||
				len(record.Record) > e.retention.maxBytes || !bytes.Equal(e.hasher.Compute(string(record.Record)), record.Hash) {
				return drwa.ErrFinalityImport
			}
			continue
		}
		if err := e.verifyRetainedWriterRecord(record.Unit, record.Shard, record.Epoch, record.Hash, record.Record); err != nil {
			return err
		}
		if e.registrationApplicationShard != nil && record.Unit == dataRetriever.ExecutionResultsUnit {
			raw, err := e.registrationApplicationWriterRecord(ref, record)
			if err != nil {
				return err
			}
			records[i].Record = raw
		}
	}
	return e.retention.retainRegistrationAck(ref, records)
}

// registrationApplicationWriterRecord extends only the local already-held
// origin. An identical published record is an idempotent retry; it grants
// no independent finality or history authority after native pruning.
func (e *drwaFinalityEvidence) registrationApplicationWriterRecord(ref drwa.RegistrationAckReferenceSnapshot, record drwa.RegistrationAckRecordSnapshot) ([]byte, error) {
	if record.Shard != ref.Shard {
		return nil, drwa.ErrFinalityImport
	}
	held, err := e.RegistrationAckSourceRecords(ref)
	if err != nil {
		return nil, err
	}
	var origin bool
	var prior []byte
	for _, item := range held {
		if !bytes.Equal(item.Hash, record.Hash) {
			continue
		}
		if item.Unit == dataRetriever.BlockHeaderUnit && item.Shard == record.Shard && item.Epoch == record.Epoch {
			origin = true
		}
		if item.Unit == dataRetriever.ExecutionResultsUnit {
			if item.Epoch != record.Epoch || !bytes.Equal(item.Record, record.Record) {
				return nil, drwa.ErrFinalityImport
			}
			prior = item.Record
		}
	}
	if !origin {
		return nil, drwa.ErrFinalityImport
	}
	if len(prior) != 0 {
		return prior, nil
	}
	return e.readRegistrationApplicationWriterResult(record)
}

// readRegistrationApplicationWriterResult reads only the upstream persisted
// writer for this epoch and digest. The generic retention reader would allow
// the selected record to act as its own independent writer, so it is not used.
func (e *drwaFinalityEvidence) readRegistrationApplicationWriterResult(record drwa.RegistrationAckRecordSnapshot) ([]byte, error) {
	if check.IfNil(e.storage) || record.Unit != dataRetriever.ExecutionResultsUnit {
		return nil, drwa.ErrFinalityImport
	}
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil || check.IfNil(storer) {
		return nil, drwa.ErrFinalityImport
	}
	raw, err := storer.GetFromEpoch(record.Hash, record.Epoch)
	if err != nil || len(raw) == 0 || len(raw) > e.retention.maxBytes || !bytes.Equal(raw, record.Record) {
		return nil, drwa.ErrFinalityImport
	}
	return bytes.Clone(raw), nil
}

func (e *drwaFinalityEvidence) RegistrationAckReferences() ([]drwa.RegistrationAckReferenceSnapshot, error) {
	if e == nil || e.retention == nil {
		return nil, drwa.ErrFinalityImport
	}
	return e.retention.registrationAckReferences()
}

func (e *drwaFinalityEvidence) ReleaseRegistrationAck(completed *drwa.RegistrationAckCompletedReference) error {
	if e == nil || e.retention == nil {
		return drwa.ErrFinalityImport
	}
	consumer, outcome := completed.Snapshot()
	return e.retention.releaseRegistrationAck(consumer, outcome)
}

// RegistrationAckSourceRecords returns only the records of the exact existing
// owner and source outcome. It never searches an arbitrary account or root.
func (e *drwaFinalityEvidence) RegistrationAckSourceRecords(ref drwa.RegistrationAckReferenceSnapshot) ([]drwa.RegistrationAckRecordSnapshot, error) {
	if e == nil || e.retention == nil {
		return nil, drwa.ErrFinalityImport
	}
	p := e.retention
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return nil, p.failure
	}
	if !p.validRegistrationReference(ref) {
		return nil, drwa.ErrFinalityImport
	}
	var out []drwa.RegistrationAckRecordSnapshot
	for _, entry := range p.entries {
		if entry.Unit != dataRetriever.BlockHeaderUnit && entry.Unit != dataRetriever.UserAccountsUnit && entry.Unit != dataRetriever.MetaBlockUnit && entry.Unit != dataRetriever.ExecutionResultsUnit {
			continue
		}
		shard := ref.Shard
		if entry.Unit == dataRetriever.MetaBlockUnit {
			shard = core.MetachainShardId
		}
		for _, old := range entry.Registration {
			if finalityRegistrationCompare(old, ref) != 0 {
				continue
			}
			if !sameRegistrationOwner(old, ref) {
				return nil, drwa.ErrFinalityImport
			}
			out = append(out, drwa.RegistrationAckRecordSnapshot{Unit: entry.Unit, Shard: shard, Epoch: entry.Epoch, Hash: bytes.Clone(entry.Hash), Record: bytes.Clone(entry.Record)})
			break
		}
	}
	return out, nil
}

var _ drwa.RegistrationAckSourceRetention = (*drwaFinalityEvidence)(nil)

var _ drwa.RegistrationAckRetentionSource = (*drwaFinalityEvidence)(nil)

// registrationAckPruningNodes is a construction-bound view of this source
// journal. Copies in other record units and generic consumers never pin trie nodes.
func (e *drwaFinalityEvidence) registrationAckPruningNodes(shard uint32) (common.ModifiedHashes, error) {
	if e == nil || e.retention == nil {
		return nil, drwa.ErrFinalityImport
	}
	p := e.retention
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return nil, p.failure
	}
	nodes := make(common.ModifiedHashes)
	for _, entry := range p.entries {
		if entry.Unit != dataRetriever.UserAccountsUnit {
			continue
		}
		for _, ref := range entry.Registration {
			if ref.Shard == shard {
				nodes[string(entry.Hash)] = struct{}{}
				break
			}
		}
	}
	return nodes, nil
}

// DismissRegistrationAckApplication removes only the native nonsettled
// application outcome. Other origins, ordinary consumers, and settled
// executions are never eligible for this local dismissal.
func (e *drwaFinalityEvidence) DismissRegistrationAckApplication(d *drwa.RegistrationAckDismissedApplication) error {
	if e == nil || e.retention == nil {
		return drwa.ErrFinalityImport
	}
	ref, hash := d.Snapshot()
	return e.retention.dismissRegistrationAckApplication(ref, hash)
}

func (p *drwaFinalityEvidenceRetention) dismissRegistrationAckApplication(ref drwa.RegistrationAckReferenceSnapshot, hash []byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if !p.validRegistrationReference(ref) || len(hash) != p.hashBytes {
		return drwa.ErrFinalityImport
	}
	origin := false
	for _, entry := range p.entries {
		for _, held := range entry.Registration {
			if finalityRegistrationCompare(held, ref) != 0 {
				continue
			}
			if !sameRegistrationOwner(held, ref) || entry.Unit == dataRetriever.ExecutionResultsUnit ||
				(entry.Unit != dataRetriever.BlockHeaderUnit && entry.Unit != dataRetriever.UserAccountsUnit) {
				return drwa.ErrFinalityImport
			}
			if entry.Unit == dataRetriever.BlockHeaderUnit {
				if !bytes.Equal(entry.Hash, hash) || origin {
					return drwa.ErrFinalityImport
				}
				origin = true
			}
		}
	}
	if !origin {
		return drwa.ErrFinalityImport
	}
	entries := make([]finalityEvidencePin, 0, len(p.entries))
	for _, entry := range p.entries {
		meta := make([]drwa.RegistrationAckReferenceSnapshot, 0, len(entry.Registration))
		removed, remains := false, false
		for _, held := range entry.Registration {
			if finalityRegistrationCompare(held, ref) == 0 {
				removed = true
				continue
			}
			remains = remains || bytes.Equal(held.Consumer, ref.Consumer)
			meta = append(meta, held)
		}
		if removed {
			if !finalityContainsConsumer(entry.Consumers, ref.Consumer) {
				return drwa.ErrFinalityImport
			}
			entry.Registration = meta
			if !remains {
				consumers := make([][]byte, 0, len(entry.Consumers))
				for _, consumer := range entry.Consumers {
					if !bytes.Equal(consumer, ref.Consumer) {
						consumers = append(consumers, consumer)
					}
				}
				entry.Consumers = consumers
			}
		}
		if len(entry.Consumers) != 0 || entry.Anchor != nil {
			entries = append(entries, entry)
		}
	}
	return p.persist(entries)
}
