package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
)

// Local native-storage metadata, not a consensus or wire representation.
// The entire bounded set is replaced atomically in its dedicated synchronous
// storage unit; reopening never depends on the cache or on the old hook.
const finalityRetentionKey = "DRWA/finality-evidence-retention/1"

type finalityEvidencePin struct {
	Unit      dataRetriever.UnitType
	Hash      []byte
	Epoch     uint32
	Record    []byte
	Consumers [][]byte
	// ProtectedConsumers are the checkpoint class references in Consumers.
	// Other native window or registry references remain independent.
	ProtectedConsumers [][]byte                                `json:",omitempty"`
	ProtectedGenesis   bool                                    `json:",omitempty"`
	Registration       []drwa.RegistrationAckReferenceSnapshot `json:",omitempty"`
	Anchor             *drwa.RegistrationAckAnchorSnapshot     `json:",omitempty"`
}

// drwaFinalityEvidenceRetention owns a bounded durable set of exact native
// records. The creation owner supplies the complete consumer identities;
// the irreversible completion owner releases only those identities. Neither
// a read nor a provisional execution is a release.
// The storer must be dedicated, non-pruned and synchronous.
type drwaFinalityEvidenceRetention struct {
	mut        sync.Mutex
	store      storage.Storer
	hashBytes  int
	maxEntries int
	maxBytes   int
	// Bound by the selected protected-child startup before its first adapter.
	// Zero means that no protected-child mode has been installed on this owner.
	maxProtectedCheckpoints int
	entries                 []finalityEvidencePin
	failure                 error
	window                  *nativeWindowStore
	// marshaller decodes native proofs; see sameNativeRecord.
	marshaller marshal.Marshalizer
}

func finalityRetentionUnit(unit dataRetriever.UnitType) bool {
	switch unit {
	case dataRetriever.BlockHeaderUnit, dataRetriever.MetaBlockUnit, dataRetriever.ProofsUnit, dataRetriever.ExecutionResultsUnit:
		return true
	default:
		return false
	}
}

func finalityPinCompare(a, b finalityEvidencePin) int {
	if a.Unit < b.Unit {
		return -1
	}
	if a.Unit > b.Unit {
		return 1
	}
	return bytes.Compare(a.Hash, b.Hash)
}

func newDRWAFinalityEvidenceRetention(store storage.Storer, hashBytes, maxEntries, maxBytes int, fresh bool) (*drwaFinalityEvidenceRetention, error) {
	if check.IfNil(store) || hashBytes <= 0 || maxEntries <= 0 || maxBytes < 2 || hashBytes > maxBytes {
		return nil, drwa.ErrFinalityImport
	}
	p := &drwaFinalityEvidenceRetention{store: store, hashBytes: hashBytes, maxEntries: maxEntries, maxBytes: maxBytes}
	raw, err := store.Get([]byte(finalityRetentionKey))
	if errors.Is(err, storage.ErrKeyNotFound) {
		if !fresh {
			return nil, drwa.ErrFinalityImport
		}
		if err = p.persist([]finalityEvidencePin{}); err != nil {
			return nil, err
		}
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if fresh {
		return nil, drwa.ErrFinalityImport
	}
	if err = p.decode(raw); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *drwaFinalityEvidenceRetention) decode(raw []byte) error {
	if len(raw) == 0 || len(raw) > p.maxBytes {
		return drwa.ErrFinalityImport
	}
	var entries []finalityEvidencePin
	if err := json.Unmarshal(raw, &entries); err != nil {
		return err
	}
	if entries == nil || len(entries) > p.maxEntries {
		return drwa.ErrFinalityImport
	}
	registrationOwners := make(map[string]drwa.RegistrationAckReferenceSnapshot)
	for i, entry := range entries {
		if !registrationRetentionUnit(entry.Unit) || len(entry.Hash) != p.hashBytes || len(entry.Record) == 0 ||
			(len(entry.Consumers) == 0 && entry.Anchor == nil) || (i > 0 && finalityPinCompare(entries[i-1], entry) >= 0) {
			return drwa.ErrFinalityImport
		}
		// Native trie nodes belong solely to exact registration references;
		// generic retention and anchor owners cannot read or release them.
		if entry.Unit == dataRetriever.UserAccountsUnit && (entry.Anchor != nil || len(entry.Registration) == 0) {
			return drwa.ErrFinalityImport
		}
		for j, consumer := range entry.Consumers {
			if len(consumer) != p.hashBytes || (j > 0 && bytes.Compare(entry.Consumers[j-1], consumer) >= 0) {
				return drwa.ErrFinalityImport
			}
		}
		if len(entry.ProtectedConsumers) != 0 {
			if entry.Unit != dataRetriever.BlockHeaderUnit && entry.Unit != dataRetriever.MetaBlockUnit &&
				entry.Unit != dataRetriever.ExecutionResultsUnit {
				return drwa.ErrFinalityImport
			}
			for j, consumer := range entry.ProtectedConsumers {
				if len(consumer) != p.hashBytes || !finalityContainsConsumer(entry.Consumers, consumer) ||
					(j > 0 && bytes.Compare(entry.ProtectedConsumers[j-1], consumer) >= 0) {
					return drwa.ErrFinalityImport
				}
			}
		}
		if entry.ProtectedGenesis && (len(entry.ProtectedConsumers) == 0 || entry.Unit == dataRetriever.ExecutionResultsUnit) {
			return drwa.ErrFinalityImport
		}
		for j, ref := range entry.Registration {
			if !p.validRegistrationReference(ref) || !finalityContainsConsumer(entry.Consumers, ref.Consumer) ||
				(j > 0 && finalityRegistrationCompare(entry.Registration[j-1], ref) >= 0) {
				return drwa.ErrFinalityImport
			}
			key := string(ref.Consumer)
			if previous, found := registrationOwners[key]; found && !sameRegistrationOwner(previous, ref) {
				return drwa.ErrFinalityImport
			}
			registrationOwners[key] = ref
		}
	}
	for _, entry := range entries {
		for _, consumer := range entry.Consumers {
			if _, registration := registrationOwners[string(consumer)]; !registration {
				if entry.Unit == dataRetriever.UserAccountsUnit {
					return drwa.ErrFinalityImport
				}
				continue
			}
			at := sort.Search(len(entry.Registration), func(i int) bool {
				return bytes.Compare(entry.Registration[i].Consumer, consumer) >= 0
			})
			if at == len(entry.Registration) || !bytes.Equal(entry.Registration[at].Consumer, consumer) {
				return drwa.ErrFinalityImport
			}
		}
	}
	protectedHeaders := make(map[string]finalityEvidencePin)
	protectedResults := make(map[string]finalityEvidencePin)
	for _, entry := range entries {
		if len(entry.ProtectedConsumers) == 0 {
			continue
		}
		key := string(entry.Hash)
		if entry.Unit == dataRetriever.ExecutionResultsUnit {
			protectedResults[key] = entry
			continue
		}
		if _, duplicate := protectedHeaders[key]; duplicate {
			return drwa.ErrFinalityImport
		}
		protectedHeaders[key] = entry
	}
	for key, header := range protectedHeaders {
		result, paired := protectedResults[key]
		if header.ProtectedGenesis {
			if paired {
				return drwa.ErrFinalityImport
			}
			continue
		}
		if !paired || result.Epoch != header.Epoch ||
			!equalFinalityConsumers(result.ProtectedConsumers, header.ProtectedConsumers) {
			return drwa.ErrFinalityImport
		}
	}
	for key := range protectedResults {
		if _, paired := protectedHeaders[key]; !paired {
			return drwa.ErrFinalityImport
		}
	}
	if err := p.validateRegistrationAnchor(entries); err != nil {
		return err
	}
	canonical, err := json.Marshal(entries)
	if err != nil || !bytes.Equal(canonical, raw) {
		return drwa.ErrFinalityImport
	}
	p.entries = entries
	return nil
}

// persist changes the in-memory view only after the durable write has
// succeeded. An ambiguous failure poisons this hook until a cold reopen.
func (p *drwaFinalityEvidenceRetention) persist(entries []finalityEvidencePin) error {
	if len(entries) > p.maxEntries {
		return drwa.ErrFinalityImport
	}
	raw, err := json.Marshal(entries)
	if err != nil || len(raw) > p.maxBytes {
		return drwa.ErrFinalityImport
	}
	if p.window != nil {
		for _, entry := range entries {
			at, found := p.position(entry.Unit, entry.Hash)
			if found && p.entries[at].Epoch == entry.Epoch && bytes.Equal(p.entries[at].Record, entry.Record) {
				continue
			}
			if err := p.window.matches(entry); err != nil {
				return err
			}
		}
	}
	if err = p.store.Put([]byte(finalityRetentionKey), raw); err != nil {
		p.failure = err
		return err
	}
	p.entries = entries
	return nil
}

func (p *drwaFinalityEvidenceRetention) position(unit dataRetriever.UnitType, hash []byte) (int, bool) {
	key := finalityEvidencePin{Unit: unit, Hash: hash}
	at := sort.Search(len(p.entries), func(i int) bool { return finalityPinCompare(p.entries[i], key) >= 0 })
	return at, at < len(p.entries) && finalityPinCompare(p.entries[at], key) == 0
}

// retain is called with the native writer's exact bytes before they become
// eligible for eviction. Repeated registration is idempotent; a different
// record under the same identity is never substituted; an equivalent native
// proof keeps the retained copy.
func (p *drwaFinalityEvidenceRetention) retain(unit dataRetriever.UnitType, epoch uint32, hash, record []byte, consumers ...[]byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if !finalityRetentionUnit(unit) || len(hash) != p.hashBytes || len(record) == 0 || len(record) > p.maxBytes ||
		len(consumers) == 0 || len(consumers) > p.maxBytes/p.hashBytes {
		return drwa.ErrFinalityImport
	}
	for _, consumer := range consumers {
		if len(consumer) != p.hashBytes {
			return drwa.ErrFinalityImport
		}
		for _, entry := range p.entries {
			for _, ref := range entry.Registration {
				if bytes.Equal(ref.Consumer, consumer) {
					return drwa.ErrFinalityImport
				}
			}
		}
	}
	at, found := p.position(unit, hash)
	entries := append([]finalityEvidencePin{}, p.entries...)
	if !found {
		if len(entries) == p.maxEntries {
			return drwa.ErrFinalityImport
		}
		entries = append(entries, finalityEvidencePin{})
		copy(entries[at+1:], entries[at:])
		entries[at] = finalityEvidencePin{Unit: unit, Epoch: epoch, Hash: bytes.Clone(hash), Record: bytes.Clone(record)}
	} else if (unit == dataRetriever.ExecutionResultsUnit && entries[at].Epoch != epoch) || !sameNativeRecord(p.marshaller, unit, entries[at].Record, record) {
		return drwa.ErrFinalityImport
	}
	refs := append([][]byte{}, entries[at].Consumers...)
	original := len(refs)
	for _, consumer := range consumers {
		pos := sort.Search(len(refs), func(i int) bool { return bytes.Compare(refs[i], consumer) >= 0 })
		if pos < len(refs) && bytes.Equal(refs[pos], consumer) {
			continue
		}
		refs = append(refs, nil)
		copy(refs[pos+1:], refs[pos:])
		refs[pos] = bytes.Clone(consumer)
	}
	if found && len(refs) == original {
		return nil
	}
	entries[at].Consumers = refs
	return p.persist(entries)
}

func (p *drwaFinalityEvidenceRetention) release(unit dataRetriever.UnitType, hash, consumer []byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if len(hash) != p.hashBytes || len(consumer) != p.hashBytes || !finalityRetentionUnit(unit) {
		return drwa.ErrFinalityImport
	}
	at, found := p.position(unit, hash)
	if !found {
		return drwa.ErrFinalityImport
	}
	entry := p.entries[at]
	if finalityContainsConsumer(entry.ProtectedConsumers, consumer) {
		return drwa.ErrFinalityImport
	}
	for _, ref := range entry.Registration {
		if bytes.Equal(ref.Consumer, consumer) {
			return drwa.ErrFinalityImport
		}
	}
	pos := sort.Search(len(entry.Consumers), func(i int) bool { return bytes.Compare(entry.Consumers[i], consumer) >= 0 })
	if pos == len(entry.Consumers) || !bytes.Equal(entry.Consumers[pos], consumer) {
		return drwa.ErrFinalityImport
	}
	entries := append([]finalityEvidencePin{}, p.entries...)
	if len(entry.Consumers) == 1 && entry.Anchor == nil {
		entries = append(entries[:at], entries[at+1:]...)
	} else {
		refs := append([][]byte{}, entry.Consumers...)
		entries[at].Consumers = append(refs[:pos], refs[pos+1:]...)
	}
	return p.persist(entries)
}

func (p *drwaFinalityEvidenceRetention) read(unit dataRetriever.UnitType, epoch uint32, hash []byte) ([]byte, error) {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return nil, p.failure
	}
	at, found := p.position(unit, hash)
	if !found {
		return nil, storage.ErrKeyNotFound
	}
	entry := p.entries[at]
	if unit == dataRetriever.ExecutionResultsUnit && entry.Epoch != epoch {
		return nil, drwa.ErrFinalityImport
	}
	return bytes.Clone(entry.Record), nil
}
