package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet/in-process only; does not satisfy any authentic-source
// requirement (entry 296). The selected record and canonical-import source
// remain test suppliers; the writes and selected-prior reads are native.
type x57C7RootAtHeader struct {
	*r57RootHistoryFixture
	token, hash []byte
}

func (s *x57C7RootAtHeader) selectVerifiedRootLineages(c nativeRootReadContext, token []byte, epoch uint64, hash []byte) ([]RootLineage, error) {
	if !bytes.Equal(token, s.token) || epoch != registrationGenesisEpoch || !bytes.Equal(hash, s.hash) {
		return nil, ErrRootEffectivity
	}
	return s.lineages, nil
}

// x57C7NativeC8Initial installs Q03's selected initial root on the C8
// metachain and one execution shard, then reads that shard's committed
// selected predecessor. It is independent of the C7 metachain store.
func x57C7NativeC8Initial(t *testing.T, token, hash []byte) (*nativeRootFenceReader, *x57C7RootAtHeader, func()) {
	t.Helper()
	selected, mapping, err := x54Q03Selected(x54Q03PacketBytes(t), RootRecoveryAuthority)
	require.NoError(t, err)
	meta := newSP222Node(t, core.MetachainShardId, true)
	shard := newSP222Node(t, 0, true)
	base := &x54TestOnlyRootSource{selected: selected, completed: make(map[RootFencePhase]RootPhaseReceipt), initial: true}
	source := &x54TestOnlyNativeAckSource{x54TestOnlyRootSource: base, meta: meta.store}
	source.shards[0] = shard.store
	writer, owner := x54RootWriter(t, meta.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err = owner.Commit()
	require.NoError(t, err)
	replica, owner := x54ReplicaWriter(t, shard.store, source, 0)
	require.NoError(t, replica.WriteInitial())
	_, _, err = owner.Commit()
	require.NoError(t, err)
	old, err := mapping.version(selected.Old)
	require.NoError(t, err)
	root, err := shard.store.RootHash()
	require.NoError(t, err)
	shard.store = qualSP224Reopen(t, shard.store)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(shard.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: shard.tipHash, HeaderNonce: shard.tip.GetNonce(), HeaderRound: shard.tip.GetRound(),
		HeaderEpoch: shard.tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := shard.imp.args
	args.Accounts = shard.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	header := shard.next(false)
	require.NoError(t, header.SetTimeStamp(20))
	prior.active, err = prior.capture(header, shard.hash(header))
	require.NoError(t, err)
	ctx, err := clock.Begin(header)
	require.NoError(t, err)
	s := &x57C7RootAtHeader{r57RootHistoryFixture: &r57RootHistoryFixture{t: t,
		root: root, predecessor: shard.tipHash, executing: shard.hash(header), shard: 0,
		lineages: []RootLineage{RootRecoveryAuthority},
		selected: map[RootLineage]nativeRootSelection{RootRecoveryAuthority: {
			version: selected.Old, versionKey: selected.Keys.OldVersion, identityKey: selected.Keys.OldIdentity,
			currentKey: selected.Keys.Current, fenceKey: selected.Keys.Fence,
		}},
	}, token: bytes.Clone(token), hash: bytes.Clone(hash)}
	reader, err := newNativeRootFenceReader(prior, ctx, s)
	require.NoError(t, err)
	before, journal := qualSP224State(t, shard.store)
	return reader, s, func() {
		defer clock.End(ctx)
		after, afterJournal := qualSP224State(t, shard.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
		require.Equal(t, old.body, qualRegistryValue(t, shard.store, string(selected.Keys.OldVersion)))
	}
}
