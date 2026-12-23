package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY14R59RootProgressVersionMappingPreservesLocalCause(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	for i := range source.selected.CreditKeys {
		source.selected.CreditKeys[i] = []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/credit/" + string(rune('0'+i)))
	}
	writer, boundary := x54RootWriter(t, n.store, source)
	require.NoError(t, writer.WriteInitial())
	_, _, err := boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, n.store, source)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	tip, tipHash := n.metaTip, n.metaHsh
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: tipHash, HeaderNonce: tip.GetNonce(), HeaderRound: tip.GetRound(), HeaderEpoch: tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	header := n.next(false)
	require.NoError(t, header.SetTimeStamp(20))
	captured, err := prior.capture(header, n.hash(header))
	require.NoError(t, err)
	prior.active = captured
	ctx, err := clock.Begin(header)
	require.NoError(t, err)
	defer clock.End(ctx)
	finality := &FinalityImport{metaControlPrior: prior, args: ArgsFinalityImport{Accounts: n.store, SelfShardID: core.MetachainShardId}}
	history, err := NewNativeRootCommittedHistoryForFinality(finality, &x54R47RootTime{header: ctx}, source.selected.Keys.History)
	require.NoError(t, err)
	c := RootNativeSelectedContext{Shard: core.MetachainShardId, Executing: n.hash(header), Predecessor: tipHash, Root: root}
	_, err = history.ReadRootEffectivityAt(c, source.selected.Old.lineage)
	require.NoError(t, err, "committed native start is a valid progress fixture")
	codec := prior.codec
	for _, tc := range []struct {
		name string
		at   int
	}{
		{"progress old version", 9},
		{"progress target version", 10},
		{"effectivity old version", 11},
		{"effectivity target version", 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test-only progress version encoder unavailable")
			marsh := codec.marshaller
			faulting := &y14R59RootHistoryEncodeFault{Marshalizer: marsh,
				tag: []byte("DRWA/TECHNICAL_ROOT_VERSION/v1"), at: tc.at,
				fault: vm.DRWALocalRecordFault("test-only progress version encoder", cause)}
			codec.marshaller = faulting
			defer func() { codec.marshaller = marsh }()
			_, err := history.ReadRootEffectivityAt(c, source.selected.Old.lineage)
			require.True(t, faulting.hit, "committed progress reached the nominated version encoding")
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}
