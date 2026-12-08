package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: use the real native local registration writer to create the
// retained first-root record. Test supplies local component permissions
// and a journal service, never a sealed role, historical network result,
// canonical finality or an ACK. The local native execution and account
// commitment determine the retained identity, not the test.
func TestDep2Round29RegistrationReconcileActualRetainedApplication(t *testing.T) {
	token, ids, legs := dep2Round29RegistrationLegs(t)
	const shard uint32 = 0
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coord, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(store, coord, sp232Holder(shard, 7)))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	registry, err := NewShardRegistry(store, shard)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	_, err = registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			Arguments: [][]byte{token, make([]byte, 8), make([]byte, 8)}},
		RecipientAddr: registryDeltaSystemAddress(shard), Function: RegistryDeltaFunctionName,
	})
	require.NoError(t, err)
	rootBefore, err := store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	destination, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: store, Marshaller: mar, Hasher: hasher, Classifier: registry,
		BuiltIns: creator.BuiltInFunctionContainer(), Shard: shard, ShardOf: coord.ComputeId, Domain: func() []byte { return bytes.Clone(sp232Domain) }, RecordBytes: 4096})
	require.NoError(t, err)
	binding, err := NewRegistrationBindingSource(store, mar, hasher, 4096)
	require.NoError(t, err)
	require.NoError(t, destination.SetGenesisBindingSource(binding))
	header := &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard, ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	// No current finality observation is claimed. The repository provider
	// is only the existing component's local fixture dependency.
	provider := &testscommon.BlockInfoProviderStub{GetBlockInfoCalled: func() common.BlockInfo { return holders.NewBlockInfo(hash, header.Nonce, rootBefore) }}
	wrapper, err := state.NewAccountsDBApi(store, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	retention := &registrationAckSourceObserver{}
	source := &registrationAckApplicationTestSource{sp222Source: &sp222Source{}, registrationAckSourceObserver: retention}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	owner, err := NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: mar, Hasher: hasher, SelfShardID: shard, Source: source,
		RecipientEvidenceBytes: 65536, RecipientProofFlags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), RecipientProofTrieDepth: 5,
		Validator: &canonicalTestValidator{marshaller: mar, hash: hasher.Compute}, Proofs: &canonicalTestProofVerifier{}, Integrity: &canonicalTestIntegrity{},
		Exclusions: exclusions, MaxRecordBytes: 4096, Activation: func(epoch uint32, round uint64) error {
			if epoch != header.Epoch || round != header.Round {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}})
	require.NoError(t, err)
	selection, err := NewRegistrationAckShardSelection(destination, owner, repo, provider)
	require.NoError(t, err)
	// TEST ONLY component permissions; no live release lookup or service.
	require.NoError(t, selection.bindNativeApplicationRetention(func() error { return nil }))
	require.NoError(t, registry.BeginExecution())
	require.NoError(t, owner.BeginBlock(header, hash))
	// Under a deliberately insufficient component retention limit, the
	// native applications cannot obtain a hold. Even the next genuine
	// fresh leg in that same journal must leave the failure latched.
	limit := owner.args.RecipientEvidenceBytes
	owner.args.RecipientEvidenceBytes = 1
	for _, leg := range []vmcommon.OutputTransfer{legs[0], legs[3]} {
		pending, applyErr := destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), leg, "budget-limited local fixture"))
		require.NoError(t, applyErr)
		require.Equal(t, vmcommon.Ok, pending.ReturnCode)
		require.True(t, owner.registrationApplication.failed)
		require.Empty(t, owner.registrationApplication.items)
		require.Nil(t, retention.selected)
	}
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(hash), ErrRegistrationAckUnavailable)
	require.Nil(t, retention.selected)
	require.NoError(t, store.RevertToSnapshot(0))
	owner.EndBlock(false)
	restored, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootBefore, restored)
	require.Zero(t, store.JournalLen())
	require.False(t, owner.registrationApplication.failed)
	owner.args.RecipientEvidenceBytes = limit
	require.NoError(t, registry.BeginExecution())
	require.NoError(t, owner.BeginBlock(header, hash))
	out, err := destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[0], "local native component application"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Len(t, owner.registrationApplication.items, 1)
	// The same operation may be rolled back and re-executed in the same
	// prospective S. A single original observation must survive, not two.
	firstObserved := owner.registrationApplication.items[0]
	firstUsed := owner.registrationApplication.used
	require.NoError(t, store.RevertToSnapshot(0))
	rolledBack, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootBefore, rolledBack)
	require.Nil(t, retention.selected)
	out, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[0], "local native component application"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Equal(t, []registrationFreshApplication{firstObserved}, owner.registrationApplication.items)
	require.Equal(t, firstUsed, owner.registrationApplication.used)
	require.False(t, owner.registrationApplication.failed)
	dep2Round29PendingApplicationRefusals(t, owner.registrationApplication, header, hash, raw, retention)
	// The same genuine notification must never allow a substituted header.
	mismatchedHeader := &block.HeaderV3{Nonce: header.Nonce, Round: header.Round, Epoch: header.Epoch,
		ShardID: header.ShardID, ChainID: []byte("different test-only header"), LastExecutionResult: &block.ExecutionResultInfo{}}
	require.ErrorIs(t, owner.registrationApplication.prepare(mismatchedHeader, hash), ErrRegistrationAckUnavailable)
	require.Nil(t, retention.selected)
	require.False(t, owner.registrationApplication.prepared)
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(hash))
	require.NotNil(t, retention.selected)
	ref, held := retention.selected.Snapshot()
	require.Equal(t, ids[0], ref.Effect)
	require.Equal(t, token, ref.Token)
	require.Equal(t, shard, ref.Shard)
	// A subsequent ordinary pending account update must not replace the
	// retained root of the original application. Roll only that update back
	// and prove the original hold can be re-observed without new pins.
	pending, err := store.RootHash()
	require.NoError(t, err)
	beforeOrdinary := store.JournalLen()
	ordinary, err := store.LoadAccount(sp232Holder(shard, 9))
	require.NoError(t, err)
	require.NoError(t, ordinary.(state.UserAccountHandler).AddToBalance(big.NewInt(1)))
	require.NoError(t, store.SaveAccount(ordinary))
	differentRoot, err := store.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, pending, differentRoot)
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(hash), ErrRegistrationAckUnavailable)
	unchangedRef, unchangedHeld := retention.selected.Snapshot()
	require.Equal(t, ref, unchangedRef)
	require.Equal(t, held, unchangedHeld)
	require.Zero(t, retention.releaseCalls)
	require.NoError(t, store.RevertToSnapshot(beforeOrdinary))
	originalRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, pending, originalRoot)
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(hash))
	unchangedRef, unchangedHeld = retention.selected.Snapshot()
	require.Equal(t, ref, unchangedRef)
	require.Equal(t, held, unchangedHeld)
	root, err := store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	require.ErrorIs(t, owner.registrationApplication.commit(mismatchedHeader, hash), ErrRegistrationAckUnavailable)
	unchangedRef, unchangedHeld = retention.selected.Snapshot()
	require.Equal(t, ref, unchangedRef)
	require.Equal(t, held, unchangedHeld)
	require.NoError(t, owner.registrationApplication.commit(header, hash))
	owner.EndBlock(true)
	require.NotEqual(t, rootBefore, root)
	require.Zero(t, store.JournalLen())
	require.NotEmpty(t, held)
	require.Equal(t, hash, held[0].Hash)
	require.Equal(t, raw, held[0].Record)
	found := false
	for _, record := range held {
		if record.Unit == dataRetriever.UserAccountsUnit && bytes.Equal(record.Hash, root) {
			found = true
		}
	}
	require.True(t, found)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: header.Nonce,
		HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root}}
	results := []data.BaseExecutionResultHandler{result}
	c := owner.registrationApplication
	assertPending := func() {
		t.Helper()
		actual, rs := retention.selected.Snapshot()
		require.Equal(t, ref, actual)
		require.Equal(t, held, rs)
		require.Zero(t, retention.releaseCalls)
		got, journal := qualSP224State(t, store)
		require.Equal(t, root, got)
		require.Zero(t, journal)
	}
	offline := errors.New("test-only component unavailable")
	allow := c.authorize
	t.Run("local read authorization unavailable", func(t *testing.T) {
		before := retention.recordReads
		c.authorize = func() error { return offline }
		require.ErrorIs(t, c.reconcileWithCurrent(results, true, nil), offline)
		c.authorize = allow
		require.Equal(t, before, retention.recordReads)
		assertPending()
	})
	t.Run("local native paths unavailable", func(t *testing.T) {
		original := retention.selected
		// Remove every retained data node except the actual main root; a
		// root record alone cannot authenticate the selected native item.
		var incomplete []RegistrationAckRecordSnapshot
		for _, r := range held {
			if r.Unit == dataRetriever.BlockHeaderUnit || bytes.Equal(r.Hash, root) {
				incomplete = append(incomplete, r)
			}
		}
		require.Less(t, len(incomplete), len(held))
		retention.selected = &RegistrationAckRetainedSelection{reference: ref, records: incomplete}
		require.ErrorIs(t, c.reconcileWithCurrent(results, true, nil), ErrRegistrationAckUnavailable)
		still, rs := retention.selected.Snapshot()
		require.Equal(t, ref, still)
		require.Equal(t, incomplete, rs)
		retention.selected = original
		assertPending()
	})
	t.Run("authorization disappears after native proof", func(t *testing.T) {
		calls := 0
		c.authorize = func() error {
			calls++
			if calls == 2 {
				return offline
			}
			return nil
		}
		require.ErrorIs(t, c.reconcileWithCurrent(results, true, nil), offline)
		c.authorize = allow
		require.Equal(t, 2, calls)
		assertPending()
	})
	t.Run("retention service rejects the exact result", func(t *testing.T) {
		retention.retainErr = offline
		require.ErrorIs(t, c.reconcileWithCurrent(results, true, nil), offline)
		retention.retainErr = nil
		assertPending()
	})
	t.Run("no native dismissal owner", func(t *testing.T) {
		require.ErrorIs(t, c.reconcileWithCurrent(results, false, nil), ErrRegistrationAckUnavailable)
		assertPending()
	})
	t.Run("local result retention and idempotent replay", func(t *testing.T) {
		require.NoError(t, c.reconcileWithCurrent(results, true, nil))
		actual, rs := retention.selected.Snapshot()
		require.Equal(t, ref, actual)
		require.Len(t, rs, len(held)+1)
		require.Equal(t, held, rs[:len(held)])
		last := rs[len(rs)-1]
		require.Equal(t, dataRetriever.ExecutionResultsUnit, last.Unit)
		require.Equal(t, hash, last.Hash)
		want, err := mar.Marshal(result)
		require.NoError(t, err)
		require.Equal(t, want, last.Record)
		require.NoError(t, c.reconcileWithCurrent(results, true, nil))
		repeated, again := retention.selected.Snapshot()
		require.Equal(t, actual, repeated)
		require.Equal(t, rs, again)
		require.Zero(t, retention.releaseCalls)
		got, journal := qualSP224State(t, store)
		require.Equal(t, root, got)
		require.Zero(t, journal)
	})
	dep2Round29CheckRetainedSelection(t, selection, source, provider, header, result, ref, token, root, hash)
}
