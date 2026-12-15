package drwa

// SYNTHETIC in-process finality membership for the destination's actual
// result. The native result and executed destination header come from the
// funded recipient operation; only enclosing H/M/B headers are test topology.

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	pools "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func x40CanonicalDestinationResult(t *testing.T, w *claudeDirectFTSourceWorld,
	r *x25RecipientSettlement, result *smartContractResult.SmartContractResult) *recipientNativeDirectFTTerminal {
	t.Helper()
	require.NotNil(t, result)
	_, sRaw, _, err := r.world.n.imp.executingBlock()
	require.NoError(t, err)
	s := &block.HeaderV3{}
	require.NoError(t, s.Unmarshal(sRaw))
	r.world.clock.End(r.context)
	root := r.world.n.commit(s)
	producer := r.world.n.self
	consumer := w.source.Coordinator.SelfId()
	require.NotEqual(t, producer, consumer)
	f := newCanonicalTestFixture(t, producer, consumer)
	resultRaw := f.encode(t, result)
	resultHash := f.hash(resultRaw)
	mini := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: producer,
		ReceiverShardID: consumer, TxHashes: [][]byte{resultHash}}
	miniHash := f.hash(f.encode(t, mini))
	descriptor := block.MiniBlockHeader{Hash: miniHash, TxCount: 1, Type: block.SmartContractResultBlock,
		SenderShardID: producer, ReceiverShardID: consumer}
	sHash := f.hash(sRaw)
	h := &block.HeaderV3{ShardID: producer, Nonce: s.Nonce + 4, Round: s.Round + 4,
		Epoch: max(s.Epoch, 4), ChainID: []byte("unit-chain"),
		ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: sHash, HeaderNonce: s.Nonce, HeaderRound: s.Round, HeaderEpoch: s.Epoch,
			RootHash: bytes.Clone(root)}, MiniBlockHeaders: []block.MiniBlockHeader{descriptor}}},
		MiniBlockHeaders: []block.MiniBlockHeader{descriptor}}
	f.w.Account.ExecutedHeader = bytes.Clone(sRaw)
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	f.metas[0].Nonce, f.metas[0].Round = h.Nonce+5, h.Round+5
	f.metas[0].Epoch = h.Epoch
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].ShardID = producer
	f.metas[0].ShardInfoProposal[0].Nonce = h.Nonce
	f.metas[0].ShardInfoProposal[0].Round = h.Round
	f.metas[0].ShardInfoProposal[0].Epoch = h.Epoch
	f.metas[0].ShardInfo[0].HeaderHash = sHash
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
	more := [][]byte{}
	for _, raw := range f.w.MetaHeaders {
		more = append(more, f.hash(raw))
	}
	b := w.c.n.next(false, more...).(*block.HeaderV3)
	b.MiniBlockHeaders = []block.MiniBlockHeader{descriptor}
	b.Epoch = h.Epoch
	b.Round = max(b.Round, f.metas[len(f.metas)-1].Round+1)
	storeHeader := func(header data.HeaderHandler, proofRaw []byte) {
		hash := f.hash(f.encode(t, header))
		w.c.n.src.headers[string(hash)] = header
		if len(proofRaw) != 0 {
			p := &block.HeaderProof{}
			require.NoError(t, p.Unmarshal(proofRaw))
			w.c.n.src.proofs[string(hash)] = p
		}
	}
	storeHeader(s, nil)
	storeHeader(legacy, nil)
	for i, meta := range f.metas {
		storeHeader(meta, f.w.MetaProofs[i])
	}
	storeHeader(h, f.w.HeaderProof)
	nativePools := pools.CreatePoolsHolder(3, consumer)
	t.Cleanup(func() { require.NoError(t, nativePools.Close()) })
	nativePools.MiniBlocks().Put(miniHash, mini, mini.Size())
	nativePools.UnsignedTransactions().AddData(resultHash, result, result.Size(),
		process.ShardCacherIdentifier(producer, consumer))
	w.c.n.imp.args.RecipientPools = nativePools
	w.c.n.imp.args.RecipientEvidenceBytes = 1 << 16
	w.c.n.imp.args.RecipientProofTrieDepth = 5
	proofFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	proofFlags.IsFlagEnabledInEpochCalled = func(core.EnableEpochFlag, uint32) bool { return false }
	w.c.n.imp.args.RecipientProofFlags = proofFlags
	w.c.n.imp.reader.validator = f.reader.validator
	w.c.n.imp.reader.proofs = f.reader.proofs
	w.c.n.imp.reader.integrity = f.reader.integrity
	w.c.clock.End(w.ctx)
	w.c.n.imp.EndBlock(false)
	w.ctx = w.c.open(b)
	coord, err := sharding.NewMultiShardCoordinator(3, consumer)
	require.NoError(t, err)
	membership, err := w.c.n.imp.readRecipientNativeDirectFTTerminal(coord, producer, resultHash)
	require.NoError(t, err)
	require.Equal(t, resultRaw, membership.member.memberRaw)
	require.Equal(t, resultHash, membership.member.memberHash)
	return membership
}
