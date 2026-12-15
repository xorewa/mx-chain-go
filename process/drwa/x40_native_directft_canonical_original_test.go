package drwa

// SYNTHETIC in-process native membership for the exact committed paid source
// original. The source trie nodes and transaction bytes are read from that
// original's native owners, never rebuilt from a recipient-side specimen.

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/factory"
	"github.com/stretchr/testify/require"
)

func x40CanonicalOriginalFromFundedSource(t *testing.T, w *claudeDirectFTSourceWorld,
	proof *x40FundedSourceProof) *claudeCovCanonicalRecipient {
	t.Helper()
	require.NotNil(t, proof)
	producer := w.source.Coordinator.SelfId()
	consumer := w.source.Coordinator.ComputeId(w.destination)
	require.NotEqual(t, producer, consumer)
	f := newCanonicalTestFixture(t, producer, consumer)
	coord, err := sharding.NewMultiShardCoordinator(3, consumer)
	require.NoError(t, err)
	txRaw, err := w.source.ProtoMarshalizer.Marshal(w.tx)
	require.NoError(t, err)
	require.Equal(t, proof.txHash, f.hash(txRaw))
	txHash := bytes.Clone(proof.txHash)
	mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: producer, ReceiverShardID: consumer,
		TxHashes: [][]byte{txHash}}
	miniHash := f.hash(f.encode(t, mini))
	descriptor := block.MiniBlockHeader{Hash: miniHash, TxCount: 1, Type: block.TxBlock,
		SenderShardID: producer, ReceiverShardID: consumer}
	s := proof.header
	h := &block.HeaderV3{ShardID: producer, Nonce: s.Nonce + 4, Round: s.Round + 4, Epoch: max(s.Epoch, 4),
		ChainID: []byte("unit-chain"), ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: bytes.Clone(proof.headerHash), HeaderNonce: s.Nonce, HeaderRound: s.Round,
			HeaderEpoch: s.Epoch, RootHash: bytes.Clone(proof.root),
		}, MiniBlockHeaders: []block.MiniBlockHeader{descriptor}}}, MiniBlockHeaders: []block.MiniBlockHeader{descriptor}}
	f.w.Account.ExecutedHeader = bytes.Clone(proof.headerRaw)
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	f.w.Account.AccountProof = proof.proofs["source"].AccountProof
	f.w.Account.DataProof = proof.proofs["source"].DataProof
	f.metas[0].Nonce, f.metas[0].Round = h.Nonce+5, h.Round+5
	f.metas[0].Epoch = h.Epoch
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].ShardID = producer
	f.metas[0].ShardInfoProposal[0].Nonce = h.Nonce
	f.metas[0].ShardInfoProposal[0].Round = h.Round
	f.metas[0].ShardInfoProposal[0].Epoch = h.Epoch
	f.metas[0].ShardInfo[0].HeaderHash = bytes.Clone(proof.headerHash)
	f.metas[0].ShardInfo[0].ShardID = producer
	f.metas[0].ShardInfo[0].Nonce = s.Nonce
	f.metas[0].ShardInfo[0].Round = s.Round
	f.metas[0].ShardInfo[0].Epoch = s.Epoch
	f.metas[0].ShardInfo[0].ShardMiniBlockHeaders = []block.MiniBlockHeader{descriptor}
	legacy := &block.MetaBlock{Nonce: f.metas[0].Nonce - 1, Round: f.metas[0].Round - 1,
		Epoch: h.Epoch, ChainID: []byte("unit-chain"), RandSeed: []byte{29}}
	f.metas[0].PrevHash = f.hash(f.encode(t, legacy))
	f.metas[0].PrevRandSeed = bytes.Clone(legacy.RandSeed)
	f.rechain(t)
	qualF4RecipientNativeProofs(t, f)
	b := &block.HeaderV3{}
	require.NoError(t, b.Unmarshal(f.w.Consumer))
	b.MiniBlockHeaders = []block.MiniBlockHeader{descriptor}
	b.MetaBlockHashes = nil
	for _, raw := range f.w.MetaHeaders {
		b.MetaBlockHashes = append(b.MetaBlockHashes, f.hash(raw))
	}
	bHash := f.hash(f.encode(t, b))
	source := &sp222Source{headers: map[string]data.HeaderHandler{}, proofs: map[string]data.HeaderProofHandler{}}
	hold := func(header data.HeaderHandler, proofRaw []byte) {
		hash := f.hash(f.encode(t, header))
		source.headers[string(hash)] = header
		if len(proofRaw) != 0 {
			p := &block.HeaderProof{}
			require.NoError(t, p.Unmarshal(proofRaw))
			source.proofs[string(hash)] = p
		}
	}
	hold(s, nil)
	hold(legacy, nil)
	for i, m := range f.metas {
		hold(m, f.w.MetaProofs[i])
	}
	hold(h, f.w.HeaderProof)
	basePools := pools.CreatePoolsHolder(3, consumer)
	t.Cleanup(func() { require.NoError(t, basePools.Close()) })
	nodeCount, nodeBytes := 1, 1
	for _, witness := range proof.proofs {
		for _, nodes := range [][][]byte{witness.AccountProof, witness.DataProof} {
			for _, encoded := range nodes {
				node, e := trie.NewInterceptedTrieNode(encoded, f.r.codec.hasher)
				require.NoError(t, e)
				nodeCount++
				nodeBytes += node.SizeInBytes() + len(node.Hash())
			}
		}
	}
	trieCache, err := cache.NewCapacityLRU(nodeCount, int64(nodeBytes))
	require.NoError(t, err)
	trieNodes, err := storageunit.NewStorageCacherAdapter(trieCache, testscommon.NewMemDbMock(),
		factory.NewTrieNodeFactory(), &marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, trieNodes.Close()) })
	nativePools := &claudeCovRecipientPools{PoolsHolder: basePools, trieNodes: trieNodes}
	nativePools.MiniBlocks().Put(miniHash, mini, mini.Size())
	nativePools.Transactions().AddData(txHash, w.tx, w.tx.Size(), process.ShardCacherIdentifier(producer, consumer))
	recipientStore := qualContainmentStore(t)
	proofFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	proofFlags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false }
	args := ArgsFinalityImport{Accounts: recipientStore, Marshaller: f.reader.accounts.args.Marshaller,
		Hasher: f.reader.accounts.args.Hasher, SelfShardID: consumer, Source: source,
		Validator: f.reader.validator, Proofs: f.reader.proofs, Integrity: f.reader.integrity,
		Exclusions: f.reader.exclusions, MaxRecordBytes: 4096,
		Activation: func(uint32, uint64) error { return nil }, RecipientPools: nativePools,
		RecipientEvidenceBytes: 1 << 16, RecipientProofFlags: proofFlags, RecipientProofTrieDepth: 5}
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, owner.BeginBlock(b, bHash))
	codec, err := newRegistrationRecords(recipientStore, f.r.codec.marshaller, f.r.codec.hasher, f.r.codec.maxBytes)
	require.NoError(t, err)
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: recipientStore, Marshaller: codec.marshaller,
		Hasher: codec.hasher, RecordBytes: codec.maxBytes})
	require.NoError(t, err)
	pricing, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: w.price})})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: recipientStore, Marshaller: codec.marshaller,
		Hasher: codec.hasher, Block: &sp223Block{hash: bHash, header: f.encode(t, b), epoch: b.Epoch},
		Prices: pricing, Limits: w.funding.args.Limits, RecordBytes: codec.maxBytes})
	require.NoError(t, err)
	return &claudeCovCanonicalRecipient{f: f, coord: coord, owner: owner, args: args, b: b, bHash: bHash,
		txHash: txHash, s: s, pools: nativePools, store: recipientStore, codec: codec, effects: effects,
		funding: funding, domain: bytes.Clone(w.c.domain), limits: claudeDirectFTLimits,
		keys: proof.keys, records: proof.records, proofs: proof.proofs, source: source,
		sHash: bytes.Clone(proof.headerHash), hHash: f.hash(f.encode(t, h))}
}
