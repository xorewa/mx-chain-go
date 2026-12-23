package drwa

import (
	"bytes"
	"fmt"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
)

// recipientNativeOriginal is private native membership, not an admitted
// source operation. Only the original block owner's read below creates it.
// An effect owner must additionally authenticate the exact source record
// at this source execution root before any recipient value operation.
type recipientNativeOriginal struct {
	owner                                    *FinalityImport
	original                                 *transaction.Transaction
	projection                               *canonicalResultProjection
	originalHash, origin, root, consumerHash []byte
	miniBlockHash                            []byte
	producer, consumer                       uint32
	miniBlockIndex, transactionIndex         int32
	effectProofBytes                         int
}

// readRecipientNativeOriginal takes no evidence from the original or caller.
// B is the actual block opened by BeginBlock. Its own incoming TxBlock and
// native, hash-bound recipient pools select the original. Only B's committed
// meta chain, the producer's proofed H and the exact S can establish source
// membership. No source account or guardian state is reconstructed here.
func (f *FinalityImport) readRecipientNativeOriginal(coordinator sharding.Coordinator, producer uint32, originalHash []byte) (*recipientNativeOriginal, error) {
	if f == nil || check.IfNil(coordinator) {
		return nil, ErrFinalityImport
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	m, err := f.readRecipientNativeMemberLocked(coordinator, producer, originalHash, block.TxBlock)
	if err != nil {
		return nil, err
	}
	_, tx, err := f.reader.accounts.decodeNativeTransactionMember(coordinator, m.miniHash, m.memberHash,
		m.miniRaw, m.memberRaw, m.producer, m.consumer, m.memberIndex, f.args.RecipientEvidenceBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if tx == nil || coordinator.ComputeId(tx.SndAddr) != m.producer || coordinator.ComputeId(tx.RcvAddr) != m.consumer {
		return nil, ErrFinalityImport
	}
	return &recipientNativeOriginal{owner: f, original: tx, projection: m.projection, originalHash: m.memberHash,
		origin: m.origin, root: m.root, consumerHash: m.consumerHash, miniBlockHash: m.miniHash,
		producer: m.producer, consumer: m.consumer, miniBlockIndex: m.miniIndex, transactionIndex: m.memberIndex,
		effectProofBytes: m.remaining}, nil
}

// recipientNativeMember is the common original-owner projection. It is
// created only inside the existing importer lock from the actual current B
// and native pools. It carries no value admission or terminal authority.
type recipientNativeMember struct {
	projection                                                           *canonicalResultProjection
	memberHash, origin, root, consumerHash, miniHash, miniRaw, memberRaw []byte
	producer, consumer                                                   uint32
	miniIndex, memberIndex                                               int32
	remaining                                                            int
}

func (f *FinalityImport) readRecipientNativeMemberLocked(coordinator sharding.Coordinator, producer uint32,
	memberHash []byte, kind block.Type) (*recipientNativeMember, error) {
	if kind != block.TxBlock && kind != block.SmartContractResultBlock {
		return nil, ErrFinalityImport
	}

	consumer := f.args.SelfShardID
	limit := f.args.RecipientEvidenceBytes
	if f.args.Activation == nil || check.IfNil(f.args.RecipientPools) || limit <= 0 {
		// The native recipient's local importer has no execution resource;
		// neither the transaction nor the committed history can supply it.
		return nil, vm.DRWAConfigFault("recipient native member resources", ErrFinalityImport)
	}
	if producer == consumer || producer >= coordinator.NumberOfShards() || consumer >= coordinator.NumberOfShards() ||
		coordinator.SelfId() != consumer || len(memberHash) != f.args.Hasher.Size() {
		return nil, ErrFinalityImport
	}
	bHash, bRaw, _, err := f.executingBlock()
	if err != nil {
		return nil, err
	}
	if len(bRaw) > limit || len(memberHash) > limit-len(bRaw) || len(bHash) > limit-len(bRaw)-len(memberHash) {
		return nil, ErrFinalityImport
	}
	decodedB, err := f.reader.header(bRaw, consumer)
	if err != nil {
		return nil, err
	}
	b, ok := decodedB.(*block.HeaderV3)
	if !ok || b == nil {
		return nil, ErrFinalityImport
	}
	memberHash = bytes.Clone(memberHash)
	remaining := limit - len(bRaw) - len(bHash) - len(memberHash)
	// V3 native execution consumes the whole incoming miniblock; it has
	// no partial-execution index (basePreProcess.computeProcessedIndexes).
	miniHash, miniRaw, txIndex, count, err := f.recipientNativeMiniBlock(b, producer, consumer, memberHash, kind, &remaining)
	if err != nil {
		return nil, err
	}
	memberRaw, err := f.recipientNativeMemberBytes(producer, consumer, memberHash, kind, remaining)
	if err != nil {
		return nil, err
	}
	remaining -= len(memberRaw)

	refs := b.GetMetaBlockHashes()
	if len(refs) == 0 || len(refs) > process.MaxMetaHeadersAllowedInOneShardBlock {
		return nil, ErrFinalityImport
	}
	chain, err := f.recipientMetaChain(refs, &remaining)
	if err != nil {
		return nil, err
	}
	origin, miniIndex, depth, err := recipientSourceProjectionOfKind(chain, producer, consumer, miniHash, count, kind)
	if err != nil {
		return nil, err
	}
	meta := chain[depth].header.(*block.MetaBlockV3)
	carrying, err := f.recipientSourceCarrier(meta, producer, origin, &remaining)
	if err != nil {
		return nil, err
	}
	executed, err := f.fetch(producer, origin)
	if err != nil {
		return nil, err
	}
	if !recipientCharge(&remaining, executed.raw, origin) {
		return nil, ErrFinalityImport
	}
	w := canonicalResultWitness{Consumer: bRaw, HeaderProof: carrying.proof,
		Account: AccountItemWitness{Header: carrying.raw, ExecutedHeader: executed.raw}}
	for _, link := range chain[:depth+1] {
		w.MetaHeaders = append(w.MetaHeaders, link.raw)
		w.MetaProofs = append(w.MetaProofs, link.proof)
	}
	// The native objects above are retrieval aids only. The same canonical
	// reader used by the importer authenticates the exact S/H/M/B relation.
	w = cloneCanonicalResultWitness(w)
	if _, err = canonicalWitnessRemaining(w, limit); err != nil {
		return nil, err
	}
	projection, err := f.reader.readBoundedContext(bHash, consumer, producer, origin, w)
	if err != nil {
		return nil, err
	}
	if len(projection.metaHeaderHashes) != depth+1 {
		return nil, ErrFinalityImport
	}
	root, err := f.reader.accounts.executionRootOf(producer, projection.carryingHeader, projection.executedHeader, origin)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if len(root) != f.args.Hasher.Size() {
		return nil, ErrFinalityImport
	}
	sourceCount, err := projectedNativeCarrierCount(projection, origin, miniHash, producer, consumer, miniIndex, kind)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if sourceCount != count {
		return nil, ErrFinalityImport
	}
	return &recipientNativeMember{projection: projection, memberHash: memberHash, origin: bytes.Clone(origin),
		root: bytes.Clone(root), consumerHash: bHash, miniHash: miniHash, miniRaw: miniRaw, memberRaw: memberRaw,
		producer: producer, consumer: consumer, miniIndex: miniIndex, memberIndex: txIndex, remaining: remaining}, nil
}

func (f *FinalityImport) recipientOriginalMiniBlock(b data.HeaderHandler, producer, consumer uint32, original []byte, remaining *int) ([]byte, []byte, int32, uint32, error) {
	return f.recipientNativeMiniBlock(b, producer, consumer, original, block.TxBlock, remaining)
}

func (f *FinalityImport) recipientNativeMiniBlock(b data.HeaderHandler, producer, consumer uint32,
	original []byte, kind block.Type, remaining *int) ([]byte, []byte, int32, uint32, error) {
	if kind != block.TxBlock && kind != block.SmartContractResultBlock {
		return nil, nil, 0, 0, ErrFinalityImport
	}
	pool := f.args.RecipientPools.MiniBlocks()
	if check.IfNil(pool) {
		return nil, nil, 0, 0, recipientPoolUnwired("miniblock")
	}
	var foundHash, foundRaw []byte
	var foundIndex int32
	var foundCount uint32
	for _, descriptor := range b.GetMiniBlockHeaderHandlers() {
		if check.IfNilReflect(descriptor) {
			return nil, nil, 0, 0, ErrFinalityImport
		}
		if descriptor.GetSenderShardID() != producer || descriptor.GetReceiverShardID() != consumer ||
			descriptor.GetTypeInt32() != int32(kind) {
			continue
		}
		hash := descriptor.GetHash()
		if len(hash) != f.args.Hasher.Size() || len(hash) > *remaining {
			return nil, nil, 0, 0, ErrFinalityImport
		}
		*remaining -= len(hash)
		value, ok := pool.Peek(hash)
		if !ok {
			// No block-execution retry re-requests a miniblock into this
			// pool (shardblockProposal.go ProcessBlockProposal takes the body
			// as its argument; only bootstrap requestMiniBlocksByHashes
			// does): this node lacks B's hash-bound miniblock, node-local.
			return nil, nil, 0, 0, recipientPoolFault("miniblock miss")
		}
		mini, typed := value.(*block.MiniBlock)
		if !typed || mini == nil {
			return nil, nil, 0, 0, recipientPoolFault("miniblock entry type")
		}
		raw, err := f.args.Marshaller.Marshal(mini)
		if err != nil {
			return nil, nil, 0, 0, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
		}
		if !bytes.Equal(f.args.Hasher.Compute(string(raw)), hash) {
			return nil, nil, 0, 0, recipientPoolFault("miniblock entry bytes")
		}
		// Hash-bound to B's descriptor: the bound below is the same on
		// every node (RecipientEvidenceBytes is the startup AggregateBytes).
		if mini.Size() > *remaining || len(raw) > *remaining {
			return nil, nil, 0, 0, ErrFinalityImport
		}
		*remaining -= len(raw)
		snapshot := &block.MiniBlock{}
		if err = f.args.Marshaller.Unmarshal(snapshot, raw); err != nil {
			return nil, nil, 0, 0, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
		}
		if snapshot.SenderShardID != producer || snapshot.ReceiverShardID != consumer || snapshot.Type != kind ||
			len(snapshot.TxHashes) > math.MaxInt32 || uint32(len(snapshot.TxHashes)) != descriptor.GetTxCount() {
			return nil, nil, 0, 0, ErrFinalityImport
		}
		for index, hashAt := range snapshot.TxHashes {
			if !bytes.Equal(hashAt, original) {
				continue
			}
			if foundHash != nil {
				return nil, nil, 0, 0, ErrFinalityImport
			}
			foundHash, foundRaw = bytes.Clone(hash), bytes.Clone(raw)
			foundIndex, foundCount = int32(index), descriptor.GetTxCount()
		}
	}
	if foundHash == nil {
		return nil, nil, 0, 0, ErrFinalityImport
	}
	return foundHash, foundRaw, foundIndex, foundCount, nil
}

func (f *FinalityImport) recipientOriginalBytes(producer, consumer uint32, original []byte, limit int) ([]byte, error) {
	pool := f.args.RecipientPools.Transactions()
	if check.IfNil(pool) {
		return nil, recipientPoolUnwired("transaction")
	}
	cache := pool.ShardDataStore(process.ShardCacherIdentifier(producer, consumer))
	if check.IfNil(cache) {
		return nil, recipientPoolMiss("transaction shard store")
	}
	value, ok := cache.Peek(original)
	if !ok {
		return nil, recipientPoolMiss("transaction")
	}
	tx, typed := value.(*transaction.Transaction)
	if !typed || tx == nil {
		return nil, recipientPoolFault("transaction entry type")
	}
	raw, err := f.args.Marshaller.Marshal(tx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(f.args.Hasher.Compute(string(raw)), original) {
		return nil, recipientPoolFault("transaction entry bytes")
	}
	if tx.Size() > limit || len(raw) > limit {
		return nil, ErrFinalityImport
	}
	return bytes.Clone(raw), nil
}

func (f *FinalityImport) recipientNativeMemberBytes(producer, consumer uint32, hash []byte, kind block.Type, limit int) ([]byte, error) {
	if kind == block.TxBlock {
		return f.recipientOriginalBytes(producer, consumer, hash, limit)
	}
	if kind != block.SmartContractResultBlock {
		return nil, ErrFinalityImport
	}
	pool := f.args.RecipientPools.UnsignedTransactions()
	if check.IfNil(pool) {
		return nil, recipientPoolUnwired("smart contract result")
	}
	cache := pool.ShardDataStore(process.ShardCacherIdentifier(producer, consumer))
	if check.IfNil(cache) {
		// shardedData.ShardDataStore: no entry of this shard pair yet.
		return nil, recipientPoolMiss("smart contract result shard store")
	}
	value, ok := cache.Peek(hash)
	if !ok {
		return nil, recipientPoolMiss("smart contract result")
	}
	result, typed := value.(*smartContractResult.SmartContractResult)
	if !typed || result == nil {
		return nil, recipientPoolFault("smart contract result entry type")
	}
	raw, err := f.args.Marshaller.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(f.args.Hasher.Compute(string(raw)), hash) {
		return nil, recipientPoolFault("smart contract result entry bytes")
	}
	if result.Size() > limit || len(raw) > limit {
		return nil, ErrFinalityImport
	}
	return bytes.Clone(raw), nil
}

// The executing block B's members are read from this node's own data pools,
// in-memory caches that are no fact of the committed chain. Upstream
// requests B's transactions and results before execution and, while any is
// missing, fails the block and retries it: ProcessBlockProposal calls
// RequestBlockTransactions (ComputeExistingAndRequestMissing over these same
// pools) and IsDataPreparedForProcessing on every attempt, and the async
// executor retries the same block (asyncExecution headersExecutor).
//
// recipientPoolMiss: a transaction or result of B this node's pool does not
// hold (yet). The next attempt requests it again: pending (block-failing,
// retried, never public, never a stop).
func recipientPoolMiss(kind string) error {
	return nativeWorkPending(fmt.Errorf("%w: recipient %s not in this node's pool", ErrFinalityImport, kind))
}

// recipientPoolFault: this node's pool holds no usable hash-bound member of
// B where every honest node executing B holds it: a miniblock miss (no retry
// requests it again), or an entry under the member's hash that is not that
// member. Node-local: the block fails and the node stops.
func recipientPoolFault(kind string) error {
	return vm.DRWALocalRecordFault("recipient pool "+kind, ErrFinalityImport)
}

// recipientPoolUnwired: the importer's pools holder lacks a pool every shard
// data pool provides (dataRetriever.PoolsHolder): wiring, node-local.
func recipientPoolUnwired(kind string) error {
	return vm.DRWAConfigFault("recipient "+kind+" pool", ErrFinalityImport)
}

// Only the exact native M descriptor, in the producer's own shard result,
// can select S. Duplicates or a source less than two proofed descendants
// from B's committed anchor are not canonical evidence.
func recipientSourceProjection(chain []*finalityHeader, producer, consumer uint32, miniHash []byte, count uint32) ([]byte, int32, int, error) {
	return recipientSourceProjectionOfKind(chain, producer, consumer, miniHash, count, block.TxBlock)
}

func recipientSourceProjectionOfKind(chain []*finalityHeader, producer, consumer uint32, miniHash []byte, count uint32,
	kind block.Type) ([]byte, int32, int, error) {
	if kind != block.TxBlock && kind != block.SmartContractResultBlock {
		return nil, 0, 0, ErrFinalityImport
	}
	var origin []byte
	var miniIndex int32
	var depth int
	for i, link := range chain {
		meta, ok := link.header.(*block.MetaBlockV3)
		if !ok || meta == nil {
			return nil, 0, 0, ErrFinalityImport
		}
		for _, shard := range meta.ShardInfo {
			if shard.ShardID != producer {
				continue
			}
			for index, descriptor := range shard.ShardMiniBlockHeaders {
				if !bytes.Equal(descriptor.Hash, miniHash) {
					continue
				}
				if origin != nil || i < 2 || index > math.MaxInt32 || descriptor.Type != kind ||
					descriptor.SenderShardID != producer || descriptor.ReceiverShardID != consumer || descriptor.TxCount != count {
					return nil, 0, 0, ErrFinalityImport
				}
				origin, miniIndex, depth = bytes.Clone(shard.HeaderHash), int32(index), i
			}
		}
	}
	if len(origin) == 0 {
		return nil, 0, 0, ErrFinalityImport
	}
	return origin, miniIndex, depth, nil
}

func (f *FinalityImport) recipientSourceCarrier(meta *block.MetaBlockV3, producer uint32, origin []byte, remaining *int) (*finalityHeader, error) {
	var carrying *finalityHeader
	for _, proposal := range meta.ShardInfoProposal {
		if proposal.ShardID != producer {
			continue
		}
		candidate, err := f.fetchProofed(producer, proposal.HeaderHash)
		if err != nil {
			return nil, err
		}
		if !recipientCharge(remaining, candidate.hash, candidate.raw, candidate.proof) {
			return nil, ErrFinalityImport
		}
		for _, result := range candidate.header.GetExecutionResultsHandlers() {
			if check.IfNil(result) || !bytes.Equal(result.GetHeaderHash(), origin) {
				continue
			}
			if carrying != nil {
				return nil, ErrFinalityImport
			}
			carrying = candidate
		}
	}
	if carrying == nil {
		return nil, ErrFinalityImport
	}
	return carrying, nil
}

// Every retrieved object, not just the ultimately selected source, consumes
// the same admitted evidence bound. No unbounded ancestry/storage search.
func recipientCharge(remaining *int, values ...[]byte) bool {
	for _, value := range values {
		if len(value) == 0 || len(value) > *remaining {
			return false
		}
		*remaining -= len(value)
	}
	return true
}

func (f *FinalityImport) recipientMetaChain(refs [][]byte, remaining *int) ([]*finalityHeader, error) {
	// Every candidate M is explicitly referenced by B's native incoming
	// carrier selection. Never search older unrelated ancestors or source
	// storage for a replacement. Canonical reader checks the full relation.
	chain := make([]*finalityHeader, 0, len(refs))
	for i := len(refs) - 1; i >= 0; i-- {
		current, err := f.fetchProofed(core.MetachainShardId, refs[i])
		if err != nil {
			// A bare import refusal from the retrieval helper means this
			// node has no usable object under B's committed reference. A
			// classified cause from its source keeps that source's class.
			if err == ErrFinalityImport ||
				(nativeHistoryNotHeld(err) && vm.ClassOfDRWAError(err) == vm.DRWADeterministic) {
				return nil, vm.DRWALocalRecordFault("executing block metachain reference", err)
			}
			return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
		}
		if _, ok := current.header.(*block.MetaBlockV3); !ok || current.header.GetNonce() == 0 ||
			!recipientCharge(remaining, current.hash, current.raw, current.proof) {
			return nil, ErrFinalityImport
		}
		if len(chain) != 0 && !bytes.Equal(chain[len(chain)-1].header.GetPrevHash(), current.hash) {
			return nil, ErrFinalityImport
		}
		chain = append(chain, current)
	}
	return chain, nil
}

// readRecipientSourceItem is the recipient-side proof consumer for the
// exclusive native source-effect owner. The owner chooses its already-defined
// protected key/account and obtains proof nodes from native evidence; the
// original transaction has no proof field or accepting route. Header bytes
// are prohibited here: only the S/H projection already authenticated by this
// importer's current B can select the exact source root. This returns a
// native protected item, not an interpreted effect or value admission.
func (f *FinalityImport) readRecipientSourceItem(membership *recipientNativeOriginal,
	account, key []byte, evidence AccountItemWitness) (*recipientSourceItem, error) {
	if f == nil {
		return nil, ErrFinalityImport
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	return f.readRecipientSourceItemLocked(membership, account, key, evidence)
}

// readRecipientSourceItemLocked is the single existing same-S verifier. Its
// caller holds the original finality importer lock so acquisition and read
// cannot be split across different active recipient blocks.
func (f *FinalityImport) readRecipientSourceItemLocked(membership *recipientNativeOriginal,
	account, key []byte, evidence AccountItemWitness) (*recipientSourceItem, error) {
	if membership == nil || membership.owner != f || membership.projection == nil ||
		len(evidence.Header) != 0 || len(evidence.ExecutedHeader) != 0 {
		return nil, ErrFinalityImport
	}
	bHash, _, _, err := f.executingBlock()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(bHash, membership.consumerHash) ||
		membership.consumer != f.args.SelfShardID || membership.producer == membership.consumer ||
		check.IfNil(f.args.RecipientProofFlags) || f.args.RecipientProofTrieDepth == 0 {
		return nil, ErrFinalityImport
	}
	remaining := membership.effectProofBytes
	if !recipientCharge(&remaining, account, key) {
		return nil, ErrFinalityImport
	}
	// Bound before taking ownership of the retrieved native proof nodes.
	proofBytes := remaining
	for _, nodes := range [][][]byte{evidence.AccountProof, evidence.DataProof} {
		if len(nodes) == 0 || len(nodes) > remaining {
			return nil, ErrFinalityImport
		}
		if !recipientCharge(&remaining, nodes...) {
			return nil, ErrFinalityImport
		}
	}
	// One original may require multiple protected source items. Consume
	// each bounded proof from the same membership's remaining allowance,
	// even if the subsequent native verifier refuses it. The finality
	// owner mutex above serializes this operation-local accounting.
	membership.effectProofBytes = remaining
	evidence = cloneCanonicalResultWitness(canonicalResultWitness{Account: evidence}).Account
	projection := membership.projection
	// Read with the actual native rules at the authenticated source epoch,
	// not the consuming block's current epoch or an owner-supplied reader.
	flags := &recipientSourceEpochFlags{EnableEpochsHandler: f.args.RecipientProofFlags, epoch: projection.executedHeader.GetEpoch()}
	cache := &convergenceProofCache{nodes: make(map[string][]byte)}
	reader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: cache, Marshaller: f.args.Marshaller,
		Hasher: f.args.Hasher, EnableEpochsHandler: flags, MaxTrieLevelInMemory: f.args.RecipientProofTrieDepth})
	if err != nil {
		return nil, err
	}
	root, err := reader.executionRootOf(membership.producer, projection.carryingHeader, projection.executedHeader, membership.origin)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(root, membership.root) {
		return nil, ErrFinalityImport
	}
	record, err := reader.readFrom(reader.fromAuthenticated(membership.producer, projection.carryingHeader,
		projection.executedHeader, membership.origin), bytes.Clone(account), bytes.Clone(key), evidence, proofBytes)
	if err != nil {
		return nil, err
	}
	if len(record) == 0 {
		return nil, ErrFinalityImport
	}
	return &recipientSourceItem{membership: membership, account: bytes.Clone(account), key: bytes.Clone(key), record: bytes.Clone(record)}, nil
}

// recipientSourceEpochFlags is a read-only view of the native configuration
// at S's exact authenticated epoch. It never changes the live epoch handler.
type recipientSourceEpochFlags struct {
	common.EnableEpochsHandler
	epoch uint32
}

func (r *recipientSourceEpochFlags) GetCurrentEpoch() uint32 { return r.epoch }
func (r *recipientSourceEpochFlags) IsFlagEnabled(flag core.EnableEpochFlag) bool {
	return r.EnableEpochsHandler.IsFlagEnabledInEpoch(flag, r.epoch)
}
func (r *recipientSourceEpochFlags) IsInterfaceNil() bool { return r == nil }

// recipientSourceItem cannot be returned by the transaction caller. Its
// only production constructor is the native proof read above. The exclusive
// F6 effect codec interprets the authenticated raw record for its own class.
type recipientSourceItem struct {
	membership   *recipientNativeOriginal
	account, key []byte
	record       []byte
}

// The exclusive native original carrier owner supplies only actual retained
// source-era physical context and independently observed carried-byte digest.
// It must establish exact original/source readiness and retention first; it
// cannot supply proof items, infer a debit from membership or admit value.
// Native recipient acquisition and verification remain in the importer.
type nativeRecipientSourceEffectOwner interface {
	nativeRecipientSourceContext(*FinalityImport, *recipientNativeOriginal) (directFTRecordLimits, []byte, error)
	IsInterfaceNil() bool
}

// recipientSourceFundingContext is the association decoded by the sole
// source-effect codec from its immutable protected record. Its values are
// observations to compare with the independently proved funding item, never
// caller-supplied prices or a source of gas authority.
type recipientSourceFundingContext struct {
	binding, priceIdentity                   []byte
	destination, success, refund, completion uint64
}

type recipientSourceEffectBinding struct {
	item    *recipientSourceItem
	member  *recipientSourceItem
	funding *recipientSourceItem
	receipt *recipientSourceItem
	// Only the actual native original carrier owner may supply the
	// approved physical limits and independent observation of the exact
	// native carried bytes. The importer supplies all protected items;
	// neither context value is inferred from the protected record.
	physicalLimits      directFTRecordLimits
	nativePayloadDigest []byte

	// Derived only by the recipient from the authenticated protected
	// record using the sole F6 codec; no context-provider field is
	// accepted as the recipient's source evidence.
	identity       valueEffectIdentity
	origin         []byte
	destination    []byte
	roles          nativeValidation.NativeOriginalSourceFacts
	fundingContext recipientSourceFundingContext
	record         *directFTSourceRecord
}

// decodeSourceEffect uses the approved F6 physical decoder at the original
// recipient's authenticated source S. The exact token/quantity come from the
// real native original parser; the payload digest comes from the native
// carrier owner, not from a caller field or the asserted source item itself.
// This is only a source prerequisite, never a destination admission.
func (m *recipientNativeOriginal) decodeSourceEffect(b *recipientSourceEffectBinding, codec *registrationRecords,
	domain, token, destination, amount []byte) (*recipientSourceEffectBinding, error) {
	if m == nil || m.owner == nil || m.projection == nil || check.IfNil(m.projection.executedHeader) || m.original == nil || b == nil ||
		b.item == nil || b.item.membership != m || !bytes.Equal(b.item.account, core.SystemAccountAddress) ||
		codec == nil || check.IfNil(codec.hasher) || len(amount) == 0 || len(amount) > b.physicalLimits.amountBytes ||
		len(b.nativePayloadDigest) != codec.hasher.Size() {
		return nil, ErrFinalityImport
	}
	key, err := directFTSourceRecordKey(codec, m.originalHash)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(b.item.key, key) {
		return nil, ErrFinalityImport
	}
	r, err := decodeDirectFTSourceRecord(codec, domain, b.item.record, b.physicalLimits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFinalityImport, vm.DRWAKeepClass(err, err))
	}
	if r == nil || r.quantity == nil || r.origin != receiptCoordinatesOf(m.projection.executedHeader) ||
		!bytes.Equal(r.roles.OriginalHash, m.originalHash) || !bytes.Equal(r.identity.token, token) ||
		!bytes.Equal(r.destination, destination) || !bytes.Equal(r.nativePayloadDigest, b.nativePayloadDigest) ||
		r.quantity.Cmp(new(big.Int).SetBytes(amount)) != 0 {
		return nil, ErrFinalityImport
	}
	verified := *b
	verified.identity = r.identity
	verified.origin = bytes.Clone(m.origin)
	verified.destination = bytes.Clone(r.destination)
	verified.roles = r.roles
	verified.fundingContext = recipientSourceFundingContext{
		binding: r.fundingBinding, priceIdentity: r.priceIdentity, destination: r.destinationGas,
		success: r.successGas, refund: r.refundGas, completion: r.completionGas,
	}
	verified.record = r
	return &verified, nil
}

// bindsSourceEffect couples the F6 owner's real proof/record with the
// exact original and its native verified source role facts. A role or
// payer is never taken from an independently supplied transaction field.
func (m *recipientNativeOriginal) bindsSourceEffect(binding *recipientSourceEffectBinding, token, destination []byte,
	source nativeValidation.NativeValidationSource, codec *registrationRecords, effects *OpenEffects, funding *CarrierFunding) bool {
	if m == nil || binding == nil || binding.item == nil || binding.item.membership != m ||
		len(binding.item.record) == 0 || !bytes.Equal(binding.item.account, core.SystemAccountAddress) || len(binding.item.key) == 0 ||
		check.IfNil(source.Hasher) || check.IfNil(source.VersionChecker) || m.original == nil ||
		!bytes.Equal(binding.origin, m.origin) || !bytes.Equal(binding.destination, destination) ||
		!bytes.Equal(m.original.RcvAddr, destination) ||
		!bytes.Equal(binding.identity.token, token) || binding.identity.class != "DIRECT_TRANSFER" ||
		len(binding.identity.effect) != source.Hasher.Size() ||
		len(binding.identity.commitment) != source.Hasher.Size() {
		return false
	}
	tx := m.original
	roles := binding.roles
	guarded := source.VersionChecker.IsGuardedTransaction(tx)
	relayed := common.IsRelayedTxV3(tx)
	payer := tx.SndAddr
	if relayed {
		payer = tx.RelayerAddr
	}
	return bytes.Equal(roles.OriginalHash, m.originalHash) && roles.SourceShard == m.producer &&
		roles.Guarded == guarded && roles.Relayed == relayed && bytes.Equal(roles.Sender, tx.SndAddr) &&
		bytes.Equal(roles.Guardian, tx.GuardianAddr) && bytes.Equal(roles.Relayer, tx.RelayerAddr) &&
		bytes.Equal(roles.FeePayer, payer) && m.bindsPendingSourceReceipt(codec, binding.receipt, payer) &&
		m.bindsSourceAccounting(binding, codec, effects, funding)
}

// bindsSourceAccounting consumes the two independent native protected items
// required by the approved P1 association. The actual source-effect codec
// supplies the immutable context; only the existing funding and accumulator
// owners derive and decode their respective native records. It must never
// load destination-local substitutes or consult the active gas schedule.
func (m *recipientNativeOriginal) bindsSourceAccounting(b *recipientSourceEffectBinding, codec *registrationRecords,
	effects *OpenEffects, funding *CarrierFunding) bool {
	if m == nil || m.owner == nil || m.projection == nil || b == nil || codec == nil || codec.state == nil ||
		effects == nil || effects.codec == nil || effects.codec.state == nil ||
		funding == nil || funding.codec == nil || funding.codec.state == nil ||
		effects.codec.state.accounts != codec.state.accounts || funding.codec.state.accounts != codec.state.accounts ||
		b.member == nil || b.member.membership != m || !bytes.Equal(b.member.account, core.SystemAccountAddress) ||
		b.funding == nil || b.funding.membership != m || !bytes.Equal(b.funding.account, core.SystemAccountAddress) {
		return false
	}
	identity := b.identity
	key, _, err := effects.member(identity.token, identity.effect, identity.commitment)
	if err != nil || !bytes.Equal(b.member.key, key) || !bytes.Equal(b.member.record, identity.commitment) {
		return false
	}
	binding, err := funding.binding(identity.class, identity.effect)
	context := b.fundingContext
	if err != nil || !bytes.Equal(context.binding, binding) ||
		!bytes.Equal(b.funding.key, append([]byte(carrierFundingPrefix), binding...)) {
		return false
	}
	retained, err := funding.decode(identity.class, binding, b.funding.record)
	return err == nil && retained != nil && retained.Phase == CarrierOpen && retained.Legs == 1 &&
		bytes.Equal(retained.Identity, context.priceIdentity) &&
		retained.Price.Destination == context.destination && retained.Price.Success == context.success &&
		retained.Price.Refund == context.refund && retained.Price.Completion == context.completion
}

// The source's actual accounting owner writes this protected receipt only
// at the successful source debit/transport boundary. Authenticate its native
// record independently of the effect owner, at the exact same S root. The
// receipt is necessary accounting evidence, never sufficient value authority.
func (m *recipientNativeOriginal) bindsPendingSourceReceipt(codec *registrationRecords, item *recipientSourceItem, payer []byte) bool {
	if m == nil || m.projection == nil || item == nil || item.membership != m ||
		!bytes.Equal(item.account, core.SystemAccountAddress) {
		return false
	}
	key, err := sourceReceiptKey(codec, m.originalHash)
	if err != nil || !bytes.Equal(item.key, key) {
		return false
	}
	receipt, err := decodeSourceReceipt(codec, m.originalHash, item.record)
	if err != nil {
		return false
	}
	coordinates := receiptCoordinatesOf(m.projection.executedHeader)
	return receipt.Source == coordinates && receipt.Updated == coordinates &&
		receipt.Outcome == SourceReceiptPending && !receipt.GasFinal && !receipt.RefundKnown &&
		!receipt.Completed && bytes.Equal(receipt.Payer, payer)
}
