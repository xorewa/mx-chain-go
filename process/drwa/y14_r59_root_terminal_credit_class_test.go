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

func TestY14R59RootTerminalCreditPreservesNativeDecoderFailure(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	source, _ := x54TestOnlyRootSelection(t)
	for i := range source.selected.CreditKeys {
		source.selected.CreditKeys[i] = []byte(core.ProtectedKeyPrefix + "TEST-ONLY/root/credit/" + string(rune('0'+i)))
	}
	canonical, err := NewRootCanonicalAckSource(source)
	require.NoError(t, err)
	writer, boundary := x54RootWriter(t, n.store, canonical)
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary = x54RootWriter(t, n.store, canonical)
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	built, err := writer.selected()
	require.NoError(t, err)
	var creditRaw [4][]byte
	for i := range creditRaw {
		origins := make([][]byte, len(source.selected.Shards))
		for shard := range origins {
			origins[shard] = writer.codec.hasher.Compute("TEST-ONLY root origin " + string(rune('0'+i)) + string(rune('0'+shard)))
		}
		fields := [][]byte{built.digest, source.selected.PhaseBindings[i], []byte{0x07}}
		creditRaw[i], err = writer.codec.frameBatch(true, append(fields, origins...)...)
		require.NoError(t, err)
	}
	for i, raw := range creditRaw {
		qualRecordPut(t, n.store, source.selected.CreditKeys[i], raw)
	}
	_, err = n.store.Commit()
	require.NoError(t, err)
	// Test-only binding of the real retained-credit reader; the canonical
	// producer and its authenticity authority are separate owner inputs.
	canonical.credits = &RootNativeAckCredit{writer: writer}
	for i := 0; i < 3; i++ {
		writer, boundary = x54RootWriter(t, n.store, canonical)
		canonical.credits.writer = writer
		require.NoError(t, writer.Advance())
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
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
	require.NoError(t, history.VerifyRootTerminalAt(c, source.selected), "all four real framed credits complete the selected clear phase")
	cause := errors.New("test-only terminal root credit decoder unavailable")
	marsh := prior.codec.marshaller
	faulting := &y14R59RootHistoryFaultMarshaller{Marshalizer: marsh, selected: creditRaw[3], at: 1,
		fault: vm.DRWALocalRecordFault("test-only terminal root credit decoder", cause)}
	prior.codec.marshaller = faulting
	defer func() { prior.codec.marshaller = marsh }()
	err = history.VerifyRootTerminalAt(c, source.selected)
	require.True(t, faulting.hit, "the fourth retained credit reached native batch decoding")
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
