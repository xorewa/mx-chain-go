package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

func sameRegistrationAnchor(a, b *drwa.RegistrationAckAnchorSnapshot) bool {
	return a != nil && b != nil && a.Nonce == b.Nonce && bytes.Equal(a.Hash, b.Hash) && bytes.Equal(a.Root, b.Root)
}

func (p *drwaFinalityEvidenceRetention) validateRegistrationAnchor(entries []finalityEvidencePin) error {
	var anchor *drwa.RegistrationAckAnchorSnapshot
	var mask uint8
	var epoch uint32
	for _, entry := range entries {
		a := entry.Anchor
		if a == nil {
			continue
		}
		if a.Nonce == 0 || len(a.Hash) != p.hashBytes || len(a.Root) != p.hashBytes || !bytes.Equal(a.Hash, entry.Hash) || (anchor != nil && !sameRegistrationAnchor(anchor, a)) {
			return drwa.ErrFinalityImport
		}
		if anchor != nil && epoch != entry.Epoch {
			return drwa.ErrFinalityImport
		}
		anchor, epoch = a, entry.Epoch
		switch entry.Unit {
		case dataRetriever.MetaBlockUnit:
			mask |= 1
		case dataRetriever.ExecutionResultsUnit:
			mask |= 2
		default:
			return drwa.ErrFinalityImport
		}
	}
	if anchor != nil && mask != 3 {
		return drwa.ErrFinalityImport
	}
	return nil
}

// The current anchor's irreversible last use is its replacement by a later
// native final tuple. Its independent ownership never releases a LEG or
// another native consumer. Both records and retirement share one journal write.
func (p *drwaFinalityEvidenceRetention) replaceRegistrationAnchor(ref drwa.RegistrationAckAnchorSnapshot, records []drwa.RegistrationAckRecordSnapshot) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if ref.Nonce == 0 || len(ref.Hash) != p.hashBytes || len(ref.Root) != p.hashBytes || len(records) != 2 {
		return drwa.ErrFinalityImport
	}
	entries := make([]finalityEvidencePin, 0, len(p.entries))
	for _, entry := range p.entries {
		if entry.Anchor != nil {
			if ref.Nonce < entry.Anchor.Nonce || (ref.Nonce == entry.Anchor.Nonce && !sameRegistrationAnchor(&ref, entry.Anchor)) {
				return drwa.ErrFinalityImport
			}
			entry.Anchor = nil
		}
		if len(entry.Consumers) != 0 {
			entries = append(entries, entry)
		}
	}
	for _, record := range records {
		if (record.Unit != dataRetriever.MetaBlockUnit && record.Unit != dataRetriever.ExecutionResultsUnit) || record.Shard != core.MetachainShardId || !bytes.Equal(record.Hash, ref.Hash) || len(record.Record) == 0 || len(record.Record) > p.recordBound() {
			return drwa.ErrFinalityImport
		}
		at, found := registrationPinPosition(entries, record.Unit, record.Hash)
		if !found {
			entries = append(entries, finalityEvidencePin{})
			copy(entries[at+1:], entries[at:])
			entries[at] = finalityEvidencePin{Unit: record.Unit, Hash: bytes.Clone(record.Hash), Epoch: record.Epoch, Record: bytes.Clone(record.Record)}
		} else if entries[at].Anchor != nil || entries[at].Epoch != record.Epoch || !bytes.Equal(entries[at].Record, record.Record) {
			return drwa.ErrFinalityImport
		}
		copyRef := ref
		copyRef.Hash, copyRef.Root = bytes.Clone(ref.Hash), bytes.Clone(ref.Root)
		entries[at].Anchor = &copyRef
	}
	if err := p.validateRegistrationAnchor(entries); err != nil {
		return err
	}
	// The same native tuple is normal during multiple private requests. Avoid
	// rewriting the journal, but never substitute different bytes for that tuple.
	same := true
	for _, record := range records {
		at, found := p.position(record.Unit, record.Hash)
		if !found || !sameRegistrationAnchor(p.entries[at].Anchor, &ref) {
			same = false
			continue
		}
		if p.entries[at].Epoch != record.Epoch || !bytes.Equal(p.entries[at].Record, record.Record) {
			return drwa.ErrFinalityImport
		}
	}
	if same {
		return nil
	}
	return p.persist(entries)
}

func (e *drwaFinalityEvidence) RetainRegistrationAckAnchor(anchor *drwa.RegistrationAckAnchor) error {
	if e == nil || e.retention == nil {
		return drwa.ErrFinalityImport
	}
	ref, records := anchor.Snapshot()
	return e.retainRegistrationAnchorRecords(ref, records)
}

// Only the opaque native source above can invoke this with production data.
func (e *drwaFinalityEvidence) retainRegistrationAnchorRecords(ref drwa.RegistrationAckAnchorSnapshot, records []drwa.RegistrationAckRecordSnapshot) error {
	if len(records) != 2 || records[0].Unit != dataRetriever.MetaBlockUnit || records[1].Unit != dataRetriever.ExecutionResultsUnit ||
		records[0].Epoch != records[1].Epoch {
		return drwa.ErrFinalityImport
	}
	for _, record := range records {
		if err := e.verifyRetainedWriterRecord(record.Unit, record.Shard, record.Epoch, record.Hash, record.Record); err != nil {
			return err
		}
	}
	header, err := process.UnmarshalHeader(core.MetachainShardId, e.marshaller, records[0].Record)
	if err != nil || !header.IsHeaderV3() || header.GetNonce() != ref.Nonce || header.GetEpoch() != records[0].Epoch {
		return drwa.ErrFinalityImport
	}
	result, err := process.UnmarshallMetaExecutionResult(e.marshaller, records[1].Record)
	if err != nil || result.GetHeaderNonce() != ref.Nonce || result.GetHeaderRound() != header.GetRound() || !bytes.Equal(result.GetRootHash(), ref.Root) {
		return drwa.ErrFinalityImport
	}
	return e.retention.replaceRegistrationAnchor(ref, records)
}

var _ drwa.RegistrationAckAnchorRetentionSource = (*drwaFinalityEvidence)(nil)
