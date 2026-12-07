package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/trie"
)

// recipientHeldTrie is a bounded read-only adapter over the existing native
// intercepted trie-node pool. It cannot request, retain, publish, evict or
// install any node. The detached nodes are operation-local only, never an
// independent historical store or authority. Repeated native reads of the
// same node share the already bounded detached content.
type recipientHeldTrie struct {
	*convergenceProofCache
	pool      storage.Cacher
	hasher    hashing.Hasher
	remaining int
}

func (r *recipientHeldTrie) Get(key []byte) ([]byte, error) {
	if len(key) != r.hasher.Size() {
		return nil, ErrInvalidAccountWitness
	}
	if held, ok := r.nodes[string(key)]; ok {
		return bytes.Clone(held), nil
	}
	raw, ok := r.pool.Peek(key)
	node, typed := raw.(*trie.InterceptedTrieNode)
	if !ok || !typed || node == nil {
		return nil, ErrInvalidAccountWitness
	}
	encoded := node.GetSerialized()
	if len(encoded) == 0 || len(encoded) > r.remaining {
		return nil, ErrInvalidAccountWitness
	}
	encoded = bytes.Clone(encoded)
	if !bytes.Equal(r.hasher.Compute(string(encoded)), key) {
		return nil, ErrInvalidAccountWitness
	}
	r.remaining -= len(encoded)
	r.nodes[string(key)] = encoded
	return bytes.Clone(encoded), nil
}

func (r *recipientHeldTrie) GetFromCurrentEpoch(key []byte) ([]byte, error) { return r.Get(key) }
func (r *recipientHeldTrie) Put(_, _ []byte) error                          { return ErrInvalidAccountWitness }

// readRecipientFreshSourceItemFromHeldTrieLocked is the existing-native P2
// recipient acquisition boundary for the exclusive first direct FT source
// owner. The four protected association keys are selected by that owner;
// their native leaves were newly written in this exact S execution. Hence
// the actual source-era flag fixes the native physical key for acquisition;
// the independent same-S verifier still reads the logical key under those
// same source-era rules. No caller proof, live source lookup, network wait,
// new topic or default resource profile is involved. Already-held nodes do
// not establish availability or retention, which remain independent gates.
func (f *FinalityImport) readRecipientFreshSourceItemFromHeldTrieLocked(membership *recipientNativeOriginal,
	key []byte) (*recipientSourceItem, error) {
	if membership == nil || membership.owner != f || membership.projection == nil ||
		check.IfNil(membership.projection.executedHeader) || check.IfNil(f.args.RecipientPools) ||
		check.IfNil(f.args.RecipientProofFlags) || f.args.RecipientProofTrieDepth == 0 {
		return nil, ErrFinalityImport
	}
	bHash, _, _, err := f.executingBlock()
	if err != nil || !bytes.Equal(bHash, membership.consumerHash) || membership.consumer != f.args.SelfShardID ||
		membership.producer == membership.consumer || len(membership.root) != f.args.Hasher.Size() || len(key) == 0 {
		return nil, ErrFinalityImport
	}
	pool := f.args.RecipientPools.TrieNodes()
	remaining := membership.effectProofBytes
	if check.IfNil(pool) || !recipientCharge(&remaining, core.SystemAccountAddress, key) || remaining <= 0 {
		return nil, ErrFinalityImport
	}
	projection := membership.projection
	flags := &recipientSourceEpochFlags{EnableEpochsHandler: f.args.RecipientProofFlags, epoch: projection.executedHeader.GetEpoch()}
	cache := &recipientHeldTrie{convergenceProofCache: &convergenceProofCache{nodes: make(map[string][]byte)},
		pool: pool, hasher: f.args.Hasher, remaining: remaining}
	// A partial native traversal is not evidence, but its actual acquisition
	// still consumes this original's existing bounded evidence allowance.
	var acquired bool
	defer func() {
		if !acquired && cache.remaining < membership.effectProofBytes {
			membership.effectProofBytes = cache.remaining
		}
	}()
	reader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: cache, Marshaller: f.args.Marshaller,
		Hasher: f.args.Hasher, EnableEpochsHandler: flags, MaxTrieLevelInMemory: f.args.RecipientProofTrieDepth})
	if err != nil {
		return nil, err
	}
	root, err := reader.executionRootOf(membership.producer, projection.carryingHeader, projection.executedHeader, membership.origin)
	if err != nil || !bytes.Equal(root, membership.root) {
		return nil, ErrFinalityImport
	}
	main, err := reader.proofTrie.Recreate(holders.NewDefaultRootHashesHolder(root))
	if err != nil {
		return nil, err
	}
	physicalKey := bytes.Clone(key)
	if core.GetVersionForNewData(flags) == core.AutoBalanceEnabled {
		physicalKey = f.args.Hasher.Compute(string(key))
	}
	witness, err := reader.buildNativeItemProofs(main, root, core.SystemAccountAddress, physicalKey, AccountItemWitness{}, remaining)
	if err != nil {
		return nil, err
	}
	// Only the original same-S verifier creates a recipientSourceItem.
	item, err := f.readRecipientSourceItemLocked(membership, core.SystemAccountAddress, key, witness)
	if err == nil {
		acquired = true
	}
	return item, err
}

// readRecipientDirectFTItemsFromHeldTrie is the sole class-scoped acquisition
// for F6's actual original carrier owner. The original selects the first and
// receipt keys; its independently proved source record selects the other two
// through their existing accounting owners. Callers cannot select another
// source item. This does not supply source-era limits or payload observation;
// the actual carrier owner must establish those independently before use.
func (f *FinalityImport) readRecipientDirectFTItemsFromHeldTrie(m *recipientNativeOriginal,
	codec *registrationRecords, domain []byte, limits directFTRecordLimits,
	effects *OpenEffects, funding *CarrierFunding) (*recipientSourceEffectBinding, error) {
	if f == nil || m == nil || m.owner != f || codec == nil || codec.state == nil || check.IfNil(codec.hasher) ||
		codec.state.accounts != f.args.Accounts || effects == nil || effects.codec == nil || effects.codec.state == nil ||
		effects.codec.state.accounts != f.args.Accounts || funding == nil || funding.codec == nil || funding.codec.state == nil ||
		funding.codec.state.accounts != f.args.Accounts {
		return nil, ErrFinalityImport
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	key, err := directFTSourceRecordKey(codec, m.originalHash)
	if err != nil {
		return nil, err
	}
	source, err := f.readRecipientFreshSourceItemFromHeldTrieLocked(m, key)
	if err != nil {
		return nil, err
	}
	record, err := decodeDirectFTSourceRecord(codec, domain, source.record, limits)
	if err != nil || record == nil || !bytes.Equal(record.roles.OriginalHash, m.originalHash) ||
		record.origin != receiptCoordinatesOf(m.projection.executedHeader) {
		return nil, ErrFinalityImport
	}
	memberKey, _, err := effects.member(record.identity.token, record.identity.effect, record.identity.commitment)
	if err != nil {
		return nil, err
	}
	binding, err := funding.binding(record.identity.class, record.identity.effect)
	if err != nil || !bytes.Equal(binding, record.fundingBinding) {
		return nil, ErrFinalityImport
	}
	member, err := f.readRecipientFreshSourceItemFromHeldTrieLocked(m, memberKey)
	if err != nil {
		return nil, err
	}
	fundingItem, err := f.readRecipientFreshSourceItemFromHeldTrieLocked(m, append([]byte(carrierFundingPrefix), binding...))
	if err != nil {
		return nil, err
	}
	receiptKey, err := sourceReceiptKey(codec, m.originalHash)
	if err != nil {
		return nil, err
	}
	receipt, err := f.readRecipientFreshSourceItemFromHeldTrieLocked(m, receiptKey)
	if err != nil {
		return nil, err
	}
	return &recipientSourceEffectBinding{item: source, member: member, funding: fundingItem, receipt: receipt, physicalLimits: limits}, nil
}
