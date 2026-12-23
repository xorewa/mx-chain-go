package processing

import (
	"bytes"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The checkpoint ceiling is installed on the same durable owner as the
// state adapters. A later writer must not commit a 51st class and leave the
// already installed Retained callback unable to read its complete set.
func (p *drwaFinalityEvidenceRetention) bindProtectedCheckpointLimit(limit int) error {
	if limit <= 0 {
		return drwa.ErrFinalityImport
	}
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil || p.maxProtectedCheckpoints != 0 && p.maxProtectedCheckpoints != limit ||
		p.protectedCheckpointCount() > limit {
		return drwa.ErrFinalityImport
	}
	p.maxProtectedCheckpoints = limit
	return nil
}

func (p *drwaFinalityEvidenceRetention) protectedCheckpointCount() int {
	count := 0
	for _, entry := range p.entries {
		if (entry.Unit == dataRetriever.BlockHeaderUnit || entry.Unit == dataRetriever.MetaBlockUnit) &&
			len(entry.ProtectedConsumers) != 0 {
			count++
		}
	}
	return count
}

func (p *drwaFinalityEvidenceRetention) canRetainProtectedHeader(unit dataRetriever.UnitType, hash []byte) bool {
	if p.maxProtectedCheckpoints == 0 {
		return true
	}
	for _, entry := range p.entries {
		if entry.Unit == unit && bytes.Equal(entry.Hash, hash) && len(entry.ProtectedConsumers) != 0 {
			return true
		}
	}
	return p.protectedCheckpointCount() < p.maxProtectedCheckpoints
}

// RetainProtectedCheckpoint records the exact local native V3 writer's header
// and execution result as one durable consumer update. The root and epoch are
// derived from those bytes; neither is chosen by this retention owner.
func (p *DRWAFinalityEvidenceRetention) RetainProtectedCheckpoint(
	marshaller marshal.Marshalizer, hasher hashing.Hasher, localShard uint32,
	headerRaw, resultRaw []byte, consumers ...[]byte,
) (ProtectedCheckpointClaim, error) {
	var none ProtectedCheckpointClaim
	if p == nil || check.IfNil(marshaller) || check.IfNil(hasher) || hasher.Size() != p.hashBytes ||
		len(headerRaw) == 0 || len(resultRaw) == 0 || len(consumers) == 0 {
		return none, drwa.ErrFinalityImport
	}
	hash := hasher.Compute(string(headerRaw))
	registryConsumer := hasher.Compute("DRWA/native-registry-origin/1:" + string(hash))
	for _, consumer := range consumers {
		if bytes.Equal(consumer, registryConsumer) {
			return none, drwa.ErrFinalityImport
		}
	}
	header, err := process.UnmarshalHeader(localShard, marshaller, headerRaw)
	if err != nil || check.IfNil(header) || !header.IsHeaderV3() || header.GetShardID() != localShard {
		return none, drwa.ErrFinalityImport
	}
	canonical, err := marshaller.Marshal(header)
	if err != nil || !bytes.Equal(canonical, headerRaw) {
		return none, drwa.ErrFinalityImport
	}
	var resultRoot, resultHash []byte
	var nonce, round uint64
	var epoch uint32
	if localShard == core.MetachainShardId {
		result, decodeErr := process.UnmarshallMetaExecutionResult(marshaller, resultRaw)
		if decodeErr != nil || check.IfNil(result) {
			return none, drwa.ErrFinalityImport
		}
		resultRoot, resultHash = result.GetRootHash(), result.GetHeaderHash()
		nonce, round, epoch = result.GetHeaderNonce(), result.GetHeaderRound(), result.GetHeaderEpoch()
		canonical, err = marshaller.Marshal(result)
	} else {
		result, decodeErr := process.UnmarshalShardExecutionResult(marshaller, resultRaw)
		if decodeErr != nil || check.IfNil(result) {
			return none, drwa.ErrFinalityImport
		}
		resultRoot, resultHash = result.GetRootHash(), result.GetHeaderHash()
		nonce, round, epoch = result.GetHeaderNonce(), result.GetHeaderRound(), result.GetHeaderEpoch()
		canonical, err = marshaller.Marshal(result)
	}
	if err != nil || !bytes.Equal(canonical, resultRaw) ||
		len(resultRoot) != p.hashBytes || !bytes.Equal(resultHash, hash) ||
		nonce != header.GetNonce() || round != header.GetRound() || epoch != header.GetEpoch() {
		return none, drwa.ErrFinalityImport
	}
	unit := dataRetriever.BlockHeaderUnit
	if localShard == core.MetachainShardId {
		unit = dataRetriever.MetaBlockUnit
	}
	if err = p.retainProtectedPair(unit, epoch, hash, headerRaw, resultRaw, consumers); err != nil {
		return none, err
	}
	ordered := make([][]byte, len(consumers))
	for i, consumer := range consumers {
		ordered[i] = bytes.Clone(consumer)
	}
	sort.Slice(ordered, func(i, j int) bool { return bytes.Compare(ordered[i], ordered[j]) < 0 })
	return ProtectedCheckpointClaim{HeaderHash: bytes.Clone(hash), Root: bytes.Clone(resultRoot),
		Epoch: epoch, Consumers: ordered}, nil
}

func (p *drwaFinalityEvidenceRetention) retainProtectedPair(unit dataRetriever.UnitType, epoch uint32,
	hash, headerRaw, resultRaw []byte, consumers [][]byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if p.hashBytes <= 0 || p.maxBytes <= 0 || len(hash) != p.hashBytes ||
		len(consumers) == 0 || len(consumers) > p.maxBytes/p.hashBytes ||
		len(headerRaw) == 0 || len(resultRaw) == 0 || len(headerRaw) > p.recordBound() || len(resultRaw) > p.recordBound() {
		return drwa.ErrFinalityImport
	}
	if !p.canRetainProtectedHeader(unit, hash) {
		return drwa.ErrFinalityImport
	}
	seenConsumers := make(map[string]struct{}, len(consumers))
	for _, consumer := range consumers {
		if len(consumer) != p.hashBytes {
			return drwa.ErrFinalityImport
		}
		if _, duplicate := seenConsumers[string(consumer)]; duplicate {
			return drwa.ErrFinalityImport
		}
		seenConsumers[string(consumer)] = struct{}{}
		for _, entry := range p.entries {
			for _, ref := range entry.Registration {
				if bytes.Equal(ref.Consumer, consumer) {
					return drwa.ErrFinalityImport
				}
			}
		}
	}
	entries := append([]finalityEvidencePin(nil), p.entries...)
	changed := false
	for _, record := range []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{{unit, headerRaw}, {dataRetriever.ExecutionResultsUnit, resultRaw}} {
		key := finalityEvidencePin{Unit: record.unit, Hash: hash}
		at := sort.Search(len(entries), func(i int) bool { return finalityPinCompare(entries[i], key) >= 0 })
		found := at < len(entries) && finalityPinCompare(entries[at], key) == 0
		if found {
			if entries[at].Epoch != epoch || entries[at].ProtectedGenesis || !bytes.Equal(entries[at].Record, record.raw) {
				return drwa.ErrFinalityImport
			}
		} else {
			if p.pinsFull(len(entries)) {
				return drwa.ErrFinalityImport
			}
			entries = append(entries, finalityEvidencePin{})
			copy(entries[at+1:], entries[at:])
			entries[at] = finalityEvidencePin{Unit: record.unit, Epoch: epoch,
				Hash: bytes.Clone(hash), Record: bytes.Clone(record.raw)}
			changed = true
		}
		refs := append([][]byte(nil), entries[at].Consumers...)
		for _, consumer := range consumers {
			pos := sort.Search(len(refs), func(i int) bool { return bytes.Compare(refs[i], consumer) >= 0 })
			if pos < len(refs) && bytes.Equal(refs[pos], consumer) {
				continue
			}
			refs = append(refs, nil)
			copy(refs[pos+1:], refs[pos:])
			refs[pos] = bytes.Clone(consumer)
			changed = true
		}
		entries[at].Consumers = refs
		protected := append([][]byte(nil), entries[at].ProtectedConsumers...)
		for _, consumer := range consumers {
			pos := sort.Search(len(protected), func(i int) bool { return bytes.Compare(protected[i], consumer) >= 0 })
			if pos < len(protected) && bytes.Equal(protected[pos], consumer) {
				continue
			}
			protected = append(protected, nil)
			copy(protected[pos+1:], protected[pos:])
			protected[pos] = bytes.Clone(consumer)
			changed = true
		}
		entries[at].ProtectedConsumers = protected
	}
	if !changed {
		return nil
	}
	return p.persist(entries)
}

// ReleaseProtectedCheckpoint drops one class's paired pins atomically only
// after that class has supplied its irreversible last-use event. Other classes
// sharing the same native checkpoint remain present.
func (p *DRWAFinalityEvidenceRetention) ReleaseProtectedCheckpoint(localShard uint32, hash, consumer []byte) error {
	if p == nil {
		return drwa.ErrFinalityImport
	}
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if len(hash) != p.hashBytes || len(consumer) != p.hashBytes {
		return drwa.ErrFinalityImport
	}
	unit := dataRetriever.BlockHeaderUnit
	if localShard == core.MetachainShardId {
		unit = dataRetriever.MetaBlockUnit
	}
	entries := append([]finalityEvidencePin(nil), p.entries...)
	var heldEpoch uint32
	for _, recordUnit := range []dataRetriever.UnitType{unit, dataRetriever.ExecutionResultsUnit} {
		key := finalityEvidencePin{Unit: recordUnit, Hash: hash}
		at := sort.Search(len(entries), func(i int) bool { return finalityPinCompare(entries[i], key) >= 0 })
		if at == len(entries) || finalityPinCompare(entries[at], key) != 0 ||
			!finalityContainsConsumer(entries[at].ProtectedConsumers, consumer) {
			return drwa.ErrFinalityImport
		}
		if recordUnit == unit {
			heldEpoch = entries[at].Epoch
		} else if entries[at].Epoch != heldEpoch {
			return drwa.ErrFinalityImport
		}
		for _, ref := range entries[at].Registration {
			if bytes.Equal(ref.Consumer, consumer) {
				return drwa.ErrFinalityImport
			}
		}
		refs := append([][]byte(nil), entries[at].Consumers...)
		pos := sort.Search(len(refs), func(i int) bool { return bytes.Compare(refs[i], consumer) >= 0 })
		refs = append(refs[:pos], refs[pos+1:]...)
		protected := append([][]byte(nil), entries[at].ProtectedConsumers...)
		protectedPos := sort.Search(len(protected), func(i int) bool { return bytes.Compare(protected[i], consumer) >= 0 })
		protected = append(protected[:protectedPos], protected[protectedPos+1:]...)
		if len(refs) == 0 && entries[at].Anchor == nil {
			entries = append(entries[:at], entries[at+1:]...)
		} else {
			entries[at].Consumers = refs
			entries[at].ProtectedConsumers = protected
		}
	}
	return p.persist(entries)
}

// ProtectedCheckpointClaim is an exact local V3 execution checkpoint or
// accepted genesis header and its still-live native consumers. Only the
// original checkpoint owner may supply
// the complete set. It is never read from a request or reconstructed from a
// root alone.
type ProtectedCheckpointClaim struct {
	HeaderHash []byte
	Root       []byte
	Epoch      uint32
	Consumers  [][]byte
	// Genesis is only for the exact accepted local nonce-zero native header.
	// The complete source must authenticate that accepted identity separately.
	Genesis bool
}

// RetainGenesisCheckpoint holds the original local genesis header for a named
// class before that class can outlive ordinary native pruning. The source of
// the accepted genesis identity remains a separate authenticated input.
func (p *DRWAFinalityEvidenceRetention) RetainGenesisCheckpoint(
	marshaller marshal.Marshalizer, hasher hashing.Hasher, localShard uint32,
	headerRaw []byte, consumers ...[]byte,
) (ProtectedCheckpointClaim, error) {
	var none ProtectedCheckpointClaim
	if p == nil || check.IfNil(marshaller) || check.IfNil(hasher) || hasher.Size() != p.hashBytes ||
		len(headerRaw) == 0 || len(consumers) == 0 {
		return none, drwa.ErrFinalityImport
	}
	header, err := process.UnmarshalHeader(localShard, marshaller, headerRaw)
	if err != nil || check.IfNil(header) || header.GetShardID() != localShard || header.GetNonce() != 0 ||
		len(header.GetRootHash()) != p.hashBytes {
		return none, drwa.ErrFinalityImport
	}
	canonical, err := marshaller.Marshal(header)
	if err != nil || !bytes.Equal(canonical, headerRaw) {
		return none, drwa.ErrFinalityImport
	}
	seenConsumers := make(map[string]struct{}, len(consumers))
	for _, consumer := range consumers {
		if len(consumer) != p.hashBytes {
			return none, drwa.ErrFinalityImport
		}
		if _, duplicate := seenConsumers[string(consumer)]; duplicate {
			return none, drwa.ErrFinalityImport
		}
		seenConsumers[string(consumer)] = struct{}{}
	}
	hash := hasher.Compute(string(headerRaw))
	registryConsumer := hasher.Compute("DRWA/native-registry-origin/1:" + string(hash))
	for _, consumer := range consumers {
		if bytes.Equal(consumer, registryConsumer) {
			return none, drwa.ErrFinalityImport
		}
	}
	unit := dataRetriever.BlockHeaderUnit
	if localShard == core.MetachainShardId {
		unit = dataRetriever.MetaBlockUnit
	}
	if err = p.retainProtectedGenesis(unit, header.GetEpoch(), hash, headerRaw, consumers); err != nil {
		return none, err
	}
	ordered := make([][]byte, len(consumers))
	for i, consumer := range consumers {
		ordered[i] = bytes.Clone(consumer)
	}
	sort.Slice(ordered, func(i, j int) bool { return bytes.Compare(ordered[i], ordered[j]) < 0 })
	return ProtectedCheckpointClaim{HeaderHash: bytes.Clone(hash), Root: bytes.Clone(header.GetRootHash()),
		Epoch: header.GetEpoch(), Consumers: ordered, Genesis: true}, nil
}

// ReleaseGenesisCheckpoint is called only by that class's irreversible
// last-use owner; other consumers of the genesis header remain pinned.
func (p *DRWAFinalityEvidenceRetention) ReleaseGenesisCheckpoint(localShard uint32, hash, consumer []byte) error {
	if p == nil {
		return drwa.ErrFinalityImport
	}
	unit := dataRetriever.BlockHeaderUnit
	if localShard == core.MetachainShardId {
		unit = dataRetriever.MetaBlockUnit
	}
	return p.releaseProtectedGenesis(unit, hash, consumer)
}

func (p *drwaFinalityEvidenceRetention) retainProtectedGenesis(unit dataRetriever.UnitType, epoch uint32,
	hash, raw []byte, consumers [][]byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if p.hashBytes <= 0 || p.maxBytes <= 0 || len(hash) != p.hashBytes || len(raw) == 0 || len(raw) > p.recordBound() ||
		len(consumers) == 0 || len(consumers) > p.maxBytes/p.hashBytes {
		return drwa.ErrFinalityImport
	}
	if !p.canRetainProtectedHeader(unit, hash) {
		return drwa.ErrFinalityImport
	}
	if _, found := p.position(dataRetriever.ExecutionResultsUnit, hash); found {
		return drwa.ErrFinalityImport
	}
	entries := append([]finalityEvidencePin(nil), p.entries...)
	key := finalityEvidencePin{Unit: unit, Hash: hash}
	at := sort.Search(len(entries), func(i int) bool { return finalityPinCompare(entries[i], key) >= 0 })
	found := at < len(entries) && finalityPinCompare(entries[at], key) == 0
	if found {
		if entries[at].Epoch != epoch || !bytes.Equal(entries[at].Record, raw) ||
			(len(entries[at].ProtectedConsumers) != 0 && !entries[at].ProtectedGenesis) {
			return drwa.ErrFinalityImport
		}
	} else {
		if p.pinsFull(len(entries)) {
			return drwa.ErrFinalityImport
		}
		entries = append(entries, finalityEvidencePin{})
		copy(entries[at+1:], entries[at:])
		entries[at] = finalityEvidencePin{Unit: unit, Epoch: epoch, Hash: bytes.Clone(hash), Record: bytes.Clone(raw)}
	}
	changed := !found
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
		var added bool
		entries[at].Consumers, added = insertProtectedConsumer(entries[at].Consumers, consumer)
		changed = changed || added
		entries[at].ProtectedConsumers, added = insertProtectedConsumer(entries[at].ProtectedConsumers, consumer)
		changed = changed || added
	}
	entries[at].ProtectedGenesis = true
	if !changed {
		return nil
	}
	return p.persist(entries)
}

func insertProtectedConsumer(refs [][]byte, consumer []byte) ([][]byte, bool) {
	pos := sort.Search(len(refs), func(i int) bool { return bytes.Compare(refs[i], consumer) >= 0 })
	if pos < len(refs) && bytes.Equal(refs[pos], consumer) {
		return refs, false
	}
	refs = append(refs, nil)
	copy(refs[pos+1:], refs[pos:])
	refs[pos] = bytes.Clone(consumer)
	return refs, true
}

func (p *drwaFinalityEvidenceRetention) releaseProtectedGenesis(unit dataRetriever.UnitType, hash, consumer []byte) error {
	p.mut.Lock()
	defer p.mut.Unlock()
	if p.failure != nil {
		return p.failure
	}
	if len(hash) != p.hashBytes || len(consumer) != p.hashBytes {
		return drwa.ErrFinalityImport
	}
	at, found := p.position(unit, hash)
	if !found || !p.entries[at].ProtectedGenesis || !finalityContainsConsumer(p.entries[at].ProtectedConsumers, consumer) {
		return drwa.ErrFinalityImport
	}
	entry := p.entries[at]
	for _, ref := range entry.Registration {
		if bytes.Equal(ref.Consumer, consumer) {
			return drwa.ErrFinalityImport
		}
	}
	entries := append([]finalityEvidencePin(nil), p.entries...)
	refs := append([][]byte(nil), entry.Consumers...)
	pos := sort.Search(len(refs), func(i int) bool { return bytes.Compare(refs[i], consumer) >= 0 })
	refs = append(refs[:pos], refs[pos+1:]...)
	protected := append([][]byte(nil), entry.ProtectedConsumers...)
	pos = sort.Search(len(protected), func(i int) bool { return bytes.Compare(protected[i], consumer) >= 0 })
	protected = append(protected[:pos], protected[pos+1:]...)
	if len(refs) == 0 && entry.Anchor == nil {
		entries = append(entries[:at], entries[at+1:]...)
	} else {
		entries[at].Consumers = refs
		entries[at].ProtectedConsumers = protected
		entries[at].ProtectedGenesis = len(protected) != 0
	}
	return p.persist(entries)
}

// NativeProtectedChildCheckpoints fills the existing state checkpoint owner
// from the same native retention owner used by processing. The SP2-49 scanner
// supplies Locate during pre-adapter composition. A missing authentic source
// refuses before any account adapter is published.
func (p *DRWAFinalityEvidenceRetention) NativeProtectedChildCheckpoints(
	source func() ([]ProtectedCheckpointClaim, error), marshaller marshal.Marshalizer, hasher hashing.Hasher,
	localShard uint32, maxLocators, maxCheckpoints int, maxBytes uint64,
) (*state.ProtectedChildCheckpoints, error) {
	if p == nil || source == nil || check.IfNil(marshaller) || check.IfNil(hasher) ||
		maxLocators <= 0 || maxCheckpoints <= 0 || maxBytes == 0 {
		return nil, drwa.ErrFinalityImport
	}
	// The native records have their own admitted aggregate byte ceiling: the
	// journal frame, or the separate native history that keeps them (EXT-6).
	// MaxBytes belongs to protected-child traversal at the state consumer.
	p.mut.Lock()
	recordBytes := p.recordBound()
	p.mut.Unlock()
	retained := p.RetainedProtectedCheckpoints(source, marshaller, hasher, localShard, maxCheckpoints, uint64(recordBytes))
	if _, err := retained(); err != nil {
		return nil, err
	}
	if err := p.bindProtectedCheckpointLimit(maxCheckpoints); err != nil {
		return nil, err
	}
	return &state.ProtectedChildCheckpoints{Retained: retained,
		MaxLocators: maxLocators, MaxCheckpoints: maxCheckpoints, MaxBytes: maxBytes}, nil
}

// NativeProtectedChildStartup binds this exact durable owner to the selected
// state storage service before either accounts adapter is published. The
// complete authenticated source and R2 limits remain mandatory inputs.
func (p *DRWAFinalityEvidenceRetention) NativeProtectedChildStartup(
	service dataRetriever.StorageService, source func() ([]ProtectedCheckpointClaim, error),
	marshaller marshal.Marshalizer, hasher hashing.Hasher, localShard uint32,
	recordBytes, amountBytes, maxLocators, maxCheckpoints int, maxBytes uint64,
) (*stateComp.ProtectedChildStartup, error) {
	if p == nil || check.IfNil(service) || source == nil || recordBytes <= 0 || amountBytes <= 0 ||
		maxLocators <= 0 || maxCheckpoints <= 0 || maxBytes == 0 {
		return nil, drwa.ErrFinalityImport
	}
	storer, err := service.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("protected child startup store", drwa.ErrFinalityImport, err)
	}
	if check.IfNil(storer) || storer != p.store {
		return nil, drwa.ErrFinalityImport
	}
	return &stateComp.ProtectedChildStartup{
		RecordBytes: recordBytes, AmountBytes: amountBytes, NativeInventory: true,
		MaxLocators: maxLocators, MaxCheckpoints: maxCheckpoints, MaxBytes: maxBytes,
		OpenCheckpoints: func(gotService dataRetriever.StorageService, _ common.Trie) (*state.ProtectedChildCheckpoints, error) {
			if gotService != service {
				return nil, drwa.ErrFinalityImport
			}
			current, currentErr := gotService.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
			if currentErr != nil {
				return nil, vm.DRWALocalRecordFault("protected child startup store", drwa.ErrFinalityImport, currentErr)
			}
			if check.IfNil(current) || current != p.store {
				return nil, drwa.ErrFinalityImport
			}
			return p.NativeProtectedChildCheckpoints(source, marshaller, hasher,
				localShard, maxLocators, maxCheckpoints, maxBytes)
		},
	}, nil
}

// NativeProtectedCheckpointClaims reads the protected classes held by this
// original durable owner. Roots and epochs come from the exact pinned native
// header and execution-result bytes, never from a caller-supplied list. The
// receiving RetainedProtectedCheckpoints verifier checks canonical encoding,
// paired records, class equality and a stable complete journal after this
// snapshot. Class owners must still register at first use and release only at
// their irreversible last use; a journal read cannot invent either event.
func (p *DRWAFinalityEvidenceRetention) NativeProtectedCheckpointClaims(
	marshaller marshal.Marshalizer, hasher hashing.Hasher, localShard uint32,
) ([]ProtectedCheckpointClaim, error) {
	if p == nil || check.IfNil(marshaller) || check.IfNil(hasher) || hasher.Size() != p.hashBytes {
		return nil, drwa.ErrFinalityImport
	}
	p.mut.Lock()
	if p.failure != nil {
		p.mut.Unlock()
		return nil, drwa.ErrFinalityImport
	}
	entries := make([]finalityEvidencePin, len(p.entries))
	for i, entry := range p.entries {
		entries[i] = entry
		entries[i].Hash = bytes.Clone(entry.Hash)
		entries[i].Record = bytes.Clone(entry.Record)
		entries[i].Consumers = cloneFinalityConsumerSet(entry.Consumers)
		entries[i].ProtectedConsumers = cloneFinalityConsumerSet(entry.ProtectedConsumers)
	}
	p.mut.Unlock()
	unit := dataRetriever.BlockHeaderUnit
	if localShard == core.MetachainShardId {
		unit = dataRetriever.MetaBlockUnit
	}
	results := make(map[string]finalityEvidencePin)
	for _, entry := range entries {
		if entry.Unit == dataRetriever.ExecutionResultsUnit {
			results[string(entry.Hash)] = entry
		}
	}
	claims := make([]ProtectedCheckpointClaim, 0)
	for _, entry := range entries {
		consumers := retainedCheckpointConsumers(entry, hasher)
		if len(consumers) == 0 || entry.Unit == dataRetriever.ExecutionResultsUnit {
			continue
		}
		if entry.Unit != unit || len(entry.Hash) != p.hashBytes {
			return nil, drwa.ErrFinalityImport
		}
		header, err := process.UnmarshalHeader(localShard, marshaller, entry.Record)
		if err != nil || check.IfNil(header) || header.GetShardID() != localShard || header.GetEpoch() != entry.Epoch {
			return nil, drwa.ErrFinalityImport
		}
		claim := ProtectedCheckpointClaim{HeaderHash: bytes.Clone(entry.Hash), Epoch: entry.Epoch,
			Consumers: cloneFinalityConsumerSet(consumers), Genesis: entry.ProtectedGenesis}
		if claim.Genesis {
			claim.Root = bytes.Clone(header.GetRootHash())
		} else {
			result, found := results[string(entry.Hash)]
			if !found || !header.IsHeaderV3() {
				return nil, drwa.ErrFinalityImport
			}
			if localShard == core.MetachainShardId {
				decoded, decodeErr := process.UnmarshallMetaExecutionResult(marshaller, result.Record)
				if decodeErr != nil || check.IfNil(decoded) {
					return nil, drwa.ErrFinalityImport
				}
				claim.Root = bytes.Clone(decoded.GetRootHash())
			} else {
				decoded, decodeErr := process.UnmarshalShardExecutionResult(marshaller, result.Record)
				if decodeErr != nil || check.IfNil(decoded) {
					return nil, drwa.ErrFinalityImport
				}
				claim.Root = bytes.Clone(decoded.GetRootHash())
			}
		}
		claims = append(claims, claim)
	}
	if len(claims) == 0 {
		return nil, drwa.ErrFinalityImport
	}
	sort.Slice(claims, func(i, j int) bool {
		return bytes.Compare(claims[i].HeaderHash, claims[j].HeaderHash) < 0
	})
	return claims, nil
}

func cloneFinalityConsumerSet(consumers [][]byte) [][]byte {
	copySet := make([][]byte, len(consumers))
	for i, consumer := range consumers {
		copySet[i] = bytes.Clone(consumer)
	}
	return copySet
}

// RetainedProtectedCheckpoints authenticates the original owner's complete
// claimed set against this same durable retention owner's exact native header
// and execution-result pins. The source must refuse when any checkpoint class
// cannot prove its start or irreversible last use. Nil is always unavailable.
// This verifier cannot itself establish that the source enumerated every
// consumer; the source binding remains a separate fail-closed admission gate.
// The byte argument caps only this native-header/result read, independently
// of the state protected-child traversal ceiling.
func (p *DRWAFinalityEvidenceRetention) RetainedProtectedCheckpoints(
	source func() ([]ProtectedCheckpointClaim, error), marshaller marshal.Marshalizer, hasher hashing.Hasher,
	localShard uint32, maxCheckpoints int, maxBytes uint64,
) func() ([]common.RootHashHolder, error) {
	return func() ([]common.RootHashHolder, error) {
		if p == nil || p.hashBytes <= 0 || p.maxEntries <= 0 || p.maxBytes <= 0 ||
			source == nil || check.IfNil(marshaller) || check.IfNil(hasher) || hasher.Size() != p.hashBytes ||
			maxCheckpoints <= 0 || maxBytes == 0 {
			return nil, drwa.ErrFinalityImport
		}
		claims, err := source()
		if err != nil {
			return nil, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
		}
		if len(claims) == 0 || len(claims) > maxCheckpoints || len(claims) > p.maxEntries {
			return nil, drwa.ErrFinalityImport
		}
		unit := dataRetriever.BlockHeaderUnit
		if localShard == core.MetachainShardId {
			unit = dataRetriever.MetaBlockUnit
		}
		out := make([]common.RootHashHolder, 0, len(claims))
		seen := make(map[string]struct{}, len(claims))
		claimedHashes := make(map[string]struct{}, len(claims))
		claimedGenesis := make(map[string]bool, len(claims))
		type observedPin struct {
			claim                ProtectedCheckpointClaim
			headerRaw, resultRaw []byte
		}
		observed := make([]observedPin, 0, len(claims))
		var used uint64
		for _, supplied := range claims {
			if len(supplied.Consumers) > p.maxBytes/p.hashBytes {
				return nil, drwa.ErrFinalityImport
			}
			claim := ProtectedCheckpointClaim{HeaderHash: bytes.Clone(supplied.HeaderHash),
				Root: bytes.Clone(supplied.Root), Epoch: supplied.Epoch,
				Consumers: make([][]byte, len(supplied.Consumers)), Genesis: supplied.Genesis}
			for i, consumer := range supplied.Consumers {
				claim.Consumers[i] = bytes.Clone(consumer)
			}
			if len(claim.HeaderHash) != hasher.Size() || len(claim.Root) != hasher.Size() ||
				len(claim.Consumers) == 0 {
				return nil, drwa.ErrFinalityImport
			}
			for i, consumer := range claim.Consumers {
				if len(consumer) != hasher.Size() || (i > 0 && bytes.Compare(claim.Consumers[i-1], consumer) >= 0) {
					return nil, drwa.ErrFinalityImport
				}
			}
			identity := string(claim.Root) + string([]byte{byte(claim.Epoch >> 24), byte(claim.Epoch >> 16), byte(claim.Epoch >> 8), byte(claim.Epoch)})
			if _, duplicate := seen[identity]; duplicate {
				return nil, drwa.ErrFinalityImport
			}
			seen[identity] = struct{}{}
			if _, duplicate := claimedHashes[string(claim.HeaderHash)]; duplicate {
				return nil, drwa.ErrFinalityImport
			}
			claimedHashes[string(claim.HeaderHash)] = struct{}{}
			claimedGenesis[string(claim.HeaderHash)] = claim.Genesis
			p.mut.Lock()
			headerAt, headerFound := p.position(unit, claim.HeaderHash)
			resultAt, resultFound := p.position(dataRetriever.ExecutionResultsUnit, claim.HeaderHash)
			var headerRaw, resultRaw []byte
			if headerFound && (claim.Genesis || resultFound) && p.failure == nil &&
				p.entries[headerAt].ProtectedGenesis == claim.Genesis &&
				equalFinalityConsumers(retainedCheckpointConsumers(p.entries[headerAt], hasher), claim.Consumers) &&
				p.entries[headerAt].Epoch == claim.Epoch &&
				(claim.Genesis || (!p.entries[resultAt].ProtectedGenesis &&
					equalFinalityConsumers(retainedCheckpointConsumers(p.entries[resultAt], hasher), claim.Consumers) &&
					p.entries[resultAt].Epoch == claim.Epoch)) {
				headerRaw = bytes.Clone(p.entries[headerAt].Record)
				if !claim.Genesis {
					resultRaw = bytes.Clone(p.entries[resultAt].Record)
				}
			}
			p.mut.Unlock()
			if len(headerRaw) == 0 || (!claim.Genesis && len(resultRaw) == 0) ||
				uint64(len(headerRaw)) > maxBytes-used {
				return nil, drwa.ErrFinalityImport
			}
			used += uint64(len(headerRaw))
			if uint64(len(resultRaw)) > maxBytes-used ||
				!bytes.Equal(hasher.Compute(string(headerRaw)), claim.HeaderHash) {
				return nil, drwa.ErrFinalityImport
			}
			used += uint64(len(resultRaw))
			header, err := process.UnmarshalHeader(localShard, marshaller, headerRaw)
			if err != nil || check.IfNil(header) || header.GetShardID() != localShard ||
				header.GetEpoch() != claim.Epoch || (claim.Genesis && (header.GetNonce() != 0 ||
				!bytes.Equal(header.GetRootHash(), claim.Root))) || (!claim.Genesis && !header.IsHeaderV3()) {
				return nil, drwa.ErrFinalityImport
			}
			canonicalHeader, err := marshaller.Marshal(header)
			if err != nil || !bytes.Equal(canonicalHeader, headerRaw) {
				return nil, drwa.ErrFinalityImport
			}
			if claim.Genesis {
				if resultFound {
					return nil, drwa.ErrFinalityImport
				}
				observed = append(observed, observedPin{claim: claim, headerRaw: headerRaw})
				out = append(out, holders.NewRootHashHolder(bytes.Clone(claim.Root), core.OptionalUint32{Value: claim.Epoch, HasValue: true}))
				continue
			}
			var resultRoot []byte
			var resultHash []byte
			var resultNonce, resultRound uint64
			var resultEpoch uint32
			if localShard == core.MetachainShardId {
				result, decodeErr := process.UnmarshallMetaExecutionResult(marshaller, resultRaw)
				if decodeErr != nil || check.IfNil(result) {
					return nil, drwa.ErrFinalityImport
				}
				resultRoot, resultHash = result.GetRootHash(), result.GetHeaderHash()
				resultNonce, resultRound, resultEpoch = result.GetHeaderNonce(), result.GetHeaderRound(), result.GetHeaderEpoch()
				canonical, encodeErr := marshaller.Marshal(result)
				if encodeErr != nil || !bytes.Equal(canonical, resultRaw) {
					return nil, drwa.ErrFinalityImport
				}
			} else {
				result, decodeErr := process.UnmarshalShardExecutionResult(marshaller, resultRaw)
				if decodeErr != nil || check.IfNil(result) {
					return nil, drwa.ErrFinalityImport
				}
				resultRoot, resultHash = result.GetRootHash(), result.GetHeaderHash()
				resultNonce, resultRound, resultEpoch = result.GetHeaderNonce(), result.GetHeaderRound(), result.GetHeaderEpoch()
				canonical, encodeErr := marshaller.Marshal(result)
				if encodeErr != nil || !bytes.Equal(canonical, resultRaw) {
					return nil, drwa.ErrFinalityImport
				}
			}
			if !bytes.Equal(resultHash, claim.HeaderHash) || !bytes.Equal(resultRoot, claim.Root) ||
				resultNonce != header.GetNonce() || resultRound != header.GetRound() || resultEpoch != claim.Epoch {
				return nil, drwa.ErrFinalityImport
			}
			observed = append(observed, observedPin{claim: claim, headerRaw: headerRaw, resultRaw: resultRaw})
			out = append(out, holders.NewRootHashHolder(bytes.Clone(claim.Root), core.OptionalUint32{Value: claim.Epoch, HasValue: true}))
		}
		// A class may release while the source is decoded. Never return the
		// mixed before/after view as one retained checkpoint set.
		p.mut.Lock()
		stable := p.failure == nil
		for _, item := range observed {
			headerAt, headerFound := p.position(unit, item.claim.HeaderHash)
			resultAt, resultFound := p.position(dataRetriever.ExecutionResultsUnit, item.claim.HeaderHash)
			if !headerFound || (!item.claim.Genesis && !resultFound) ||
				!bytes.Equal(p.entries[headerAt].Record, item.headerRaw) ||
				p.entries[headerAt].Epoch != item.claim.Epoch ||
				p.entries[headerAt].ProtectedGenesis != item.claim.Genesis ||
				!equalFinalityConsumers(retainedCheckpointConsumers(p.entries[headerAt], hasher), item.claim.Consumers) ||
				(item.claim.Genesis && resultFound) ||
				(!item.claim.Genesis && (!bytes.Equal(p.entries[resultAt].Record, item.resultRaw) ||
					p.entries[resultAt].Epoch != item.claim.Epoch ||
					!equalFinalityConsumers(retainedCheckpointConsumers(p.entries[resultAt], hasher), item.claim.Consumers))) {
				stable = false
				break
			}
		}
		// A source cannot hide another local execution checkpoint that this
		// owner already pins. Unpaired results are ambiguous and refuse.
		otherUnit := dataRetriever.MetaBlockUnit
		if unit == dataRetriever.MetaBlockUnit {
			otherUnit = dataRetriever.BlockHeaderUnit
		}
		for _, entry := range p.entries {
			if entry.Unit == unit && len(retainedCheckpointConsumers(entry, hasher)) != 0 {
				pinnedHeader, decodeErr := process.UnmarshalHeader(localShard, marshaller, entry.Record)
				if decodeErr != nil || check.IfNil(pinnedHeader) {
					stable = false
					break
				}
				if pinnedHeader.GetShardID() == localShard {
					_, hasResult := p.position(dataRetriever.ExecutionResultsUnit, entry.Hash)
					genesisClaim := claimedGenesis[string(entry.Hash)]
					if (!pinnedHeader.IsHeaderV3() || !hasResult) &&
						!(pinnedHeader.GetNonce() == 0 && genesisClaim && !hasResult) {
						stable = false
						break
					}
				}
			}
			if entry.Unit != dataRetriever.ExecutionResultsUnit || len(retainedCheckpointConsumers(entry, hasher)) == 0 {
				continue
			}
			localAt, local := p.position(unit, entry.Hash)
			_, foreign := p.position(otherUnit, entry.Hash)
			if local {
				pinnedHeader, decodeErr := process.UnmarshalHeader(localShard, marshaller, p.entries[localAt].Record)
				if decodeErr != nil || check.IfNil(pinnedHeader) {
					stable = false
					break
				}
				if pinnedHeader.GetShardID() != localShard {
					local, foreign = false, true
				}
			}
			_, claimed := claimedHashes[string(entry.Hash)]
			if !local || foreign || !claimed || claimedGenesis[string(entry.Hash)] {
				stable = false
				break
			}
		}
		p.mut.Unlock()
		if !stable {
			return nil, drwa.ErrFinalityImport
		}
		return out, nil
	}
}

func equalFinalityConsumers(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// X71's registry class already has an authenticated last-use release. Its
// existing named reference is part of the retained set while present on both
// native checkpoint records; ordinary window references are not.
func retainedCheckpointConsumers(entry finalityEvidencePin, hasher hashing.Hasher) [][]byte {
	refs := entry.ProtectedConsumers
	registry := hasher.Compute("DRWA/native-registry-origin/1:" + string(entry.Hash))
	if !finalityContainsConsumer(entry.Consumers, registry) || finalityContainsConsumer(refs, registry) {
		return refs
	}
	refs = append([][]byte(nil), refs...)
	refs, _ = insertProtectedConsumer(refs, registry)
	return refs
}
