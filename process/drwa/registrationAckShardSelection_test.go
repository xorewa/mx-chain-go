package drwa

import (
	"bytes"
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/api"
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
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// The fixture wrapper delegates only to its underlying actual native store.
func (s *qualNativeStore) ReadRegistrationApplicationPaths(key []byte, maximumBytes int) ([]byte, [][]byte, [][]byte, error) {
	return s.AccountsAdapter.(*state.AccountsDB).ReadRegistrationApplicationPaths(key, maximumBytes)
}

type registrationAckApplicationTestSource struct {
	*sp222Source
	*registrationAckSourceObserver
}

// No independent finalized historical owner is available in this process
// fixture. Its only response is a dependency refusal, never proof or authority.
func (*registrationAckApplicationTestSource) ReadFinalizedRegistrationResult(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
	return nil, nil, ErrRegistrationAckUnavailable
}

// The native origin's actual local registration output is passed to the
// existing destination owner. No ACK, header proof or canonical witness is
// constructed or consumed. The final coordinate provider is a unit fixture.
func checkRegistrationAckShardOwner(t *testing.T, token []byte, ids [][]byte, legs []vmcommon.OutputTransfer, refuseFinalObservation ...bool) (nativeRegistrationAppliedSource, nativeRegistrationAppliedSource) {
	t.Helper()
	require.Len(t, legs, 6)
	const shard uint32 = 0
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(store, coordinator, sp232Holder(shard, 7)))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	builtIns := creator.BuiltInFunctionContainer()
	registry, err := NewShardRegistry(store, shard)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	// Existing normal local registry fixture; it is not a live membership proof.
	_, err = registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			Arguments: [][]byte{token, make([]byte, 8), make([]byte, 8)}},
		RecipientAddr: registryDeltaSystemAddress(shard), Function: RegistryDeltaFunctionName})
	require.NoError(t, err)
	_, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	destination, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: store, Marshaller: mar, Hasher: hasher, Classifier: registry,
		BuiltIns: builtIns, Shard: shard, ShardOf: coordinator.ComputeId, Domain: func() []byte { return bytes.Clone(sp232Domain) }, RecordBytes: 4096})
	require.NoError(t, err)
	binding, err := NewRegistrationBindingSource(store, mar, hasher, 4096)
	require.NoError(t, err)
	require.NoError(t, destination.SetGenesisBindingSource(binding))
	require.NoError(t, registry.BeginExecution())
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[0], "local native fixture result"))
	require.NoError(t, err)
	root, err := store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())

	header := &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard, ChainID: []byte("unit-chain")}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	info := holders.NewBlockInfo(hash, header.Nonce, root)
	provider := &testscommon.BlockInfoProviderStub{GetBlockInfoCalled: func() common.BlockInfo { return info }}
	wrapper, err := state.NewAccountsDBApi(store, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: header.Nonce,
		HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	source := &sp222Source{headers: map[string]data.HeaderHandler{string(hash): header}, results: map[string][]byte{string(hash): resultRaw}, resultEpoch: map[string]uint32{string(hash): header.Epoch}}
	observer := &registrationAckSourceObserver{}
	applicationSource := &registrationAckApplicationTestSource{sp222Source: source, registrationAckSourceObserver: observer}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	owner, err := NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: mar, Hasher: hasher, SelfShardID: shard, Source: applicationSource,
		RecipientEvidenceBytes: 65536, RecipientProofFlags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), RecipientProofTrieDepth: 5,
		Validator: &canonicalTestValidator{marshaller: mar, hash: hasher.Compute}, Proofs: &canonicalTestProofVerifier{}, Integrity: &canonicalTestIntegrity{},
		Exclusions: exclusions, MaxRecordBytes: 4096, Activation: func(epoch uint32, round uint64) error {
			if epoch != header.Epoch || (round != header.Round && round != header.Round+1) {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}})
	require.NoError(t, err)
	selection, err := NewRegistrationAckShardSelection(destination, owner, repo, provider)
	require.NoError(t, err)
	// The native commit hook is inert without this classified owner, and
	// with the owner installed but no fresh application in execution.
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(hash))
	require.NoError(t, selection.bindNativeApplicationRetention(func() error { return nil }))
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(hash))
	require.NoError(t, owner.registrationApplication.commit(header, hash))
	require.NoError(t, owner.registrationApplication.reconcileCurrentApplicationSettlement(context.Background()))
	// The genuine local fixture lacks a sealed native role, so it cannot
	// activate the terminal consumer or obtain remote current authority.
	terminal, err := selection.StartNativeApplicationTerminalObserver()
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Nil(t, terminal)
	view, err := selection.Select(token, ids[0])
	require.NoError(t, err)
	require.Equal(t, ids[0], view.EffectID)
	require.Equal(t, shard, view.Shard)
	require.Equal(t, header.Nonce, view.FinalNonce)
	require.Equal(t, hash, view.FinalHash)
	require.Equal(t, root, view.FinalRoot)
	_, err = selection.Select(token, ids[1]) // actual second effect not applied
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = selection.Select(token, nil)
	require.Error(t, err)
	source.failure = ErrRegistrationAckUnavailable
	_, err = selection.Select(token, ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	source.failure = nil
	// An existing effect does not authorize a different token.
	_, err = selection.Select([]byte("OTHER-000001"), ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	currentReads := 0
	provider.GetBlockInfoCalled = func() common.BlockInfo {
		currentReads++
		if currentReads > 2 {
			return nil
		}
		return info
	}
	_, err = selection.Select(token, ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
	missingCoordinates := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
		return nil, nil, nil
	}}
	missingSelection, err := NewRegistrationAckShardSelection(destination, owner, missingCoordinates, provider)
	require.NoError(t, err)
	_, err = missingSelection.Select(token, ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = NewRegistrationAckShardSelection(destination, owner, nil, provider)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = (*RegistrationAckShardSelection)(nil).Select(token, ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	unavailable := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
		return nil, nil, ErrRegistrationAckUnavailable
	}}
	selection, err = NewRegistrationAckShardSelection(destination, owner, unavailable, provider)
	require.NoError(t, err)
	_, err = selection.Select(token, ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Zero(t, store.JournalLen())
	finalRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, finalRoot)
	// Obtain the actual native item and Patricia proofs from the very same
	// committed shard root; these are component-fixture observations only.
	carrier, key, err := destination.appliedLegKey(ids[0])
	require.NoError(t, err)
	account, err := store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	value, err := carrier.readAppliedAccount(account.(state.UserAccountHandler), key)
	require.NoError(t, err)
	args, _ := qualContainmentArgs(t, store.backing)
	main, err := args.Trie.Recreate(holders.NewDefaultRootHashesHolder(root))
	require.NoError(t, err)
	accountProof, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	dataProof, _, err := account.(state.UserAccountHandler).DataTrie().(common.Trie).GetProof(key)
	require.NoError(t, err)
	initial := nativeRegistrationAppliedSource{hash: hash, root: root, value: value, nonce: header.Nonce, accountProof: accountProof, dataProof: dataProof}
	// A separate actual native applied LEG advances the shard's committed
	// root. The first LEG remains immutable in the new native state. These
	// are independent component coordinates, not live finality evidence.
	next := &block.HeaderV3{Nonce: header.Nonce + 1, Round: header.Round + 1, Epoch: header.Epoch, ShardID: shard, ChainID: bytes.Clone(header.ChainID), PrevHash: bytes.Clone(hash), LastExecutionResult: &block.ExecutionResultInfo{}}
	nextRaw, err := mar.Marshal(next)
	require.NoError(t, err)
	nextHash := hasher.Compute(string(nextRaw))
	// A bounded observation that cannot contain the actual native item
	// refuses preparation and leaves no retained data. Use the same
	// production writer in a separate rolled-back component execution.
	require.NoError(t, registry.BeginExecution())
	require.NoError(t, owner.BeginBlock(next, nextHash))
	normalObservationBound := owner.args.RecipientEvidenceBytes
	owner.args.RecipientEvidenceBytes = 1 // labelled synthetic shortage
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[3], "bounded local native fixture result"))
	require.NoError(t, err)
	require.True(t, owner.registrationApplication.failed)
	require.Empty(t, owner.registrationApplication.items)
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(nextHash), ErrRegistrationAckUnavailable)
	require.Nil(t, observer.selected)
	require.NoError(t, store.RevertToSnapshot(0))
	// Once an execution's observation has failed, a later real
	// application in that same execution cannot restore it. A new
	// execution is required before retention may be prepared again.
	owner.args.RecipientEvidenceBytes = normalObservationBound
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[3], "bounded local native fixture result"))
	require.NoError(t, err)
	require.True(t, owner.registrationApplication.failed)
	require.Empty(t, owner.registrationApplication.items)
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(nextHash), ErrRegistrationAckUnavailable)
	require.Nil(t, observer.selected)
	require.NoError(t, store.RevertToSnapshot(0))
	owner.EndBlock(false)
	owner.args.RecipientEvidenceBytes = normalObservationBound
	require.Empty(t, owner.registrationApplication.items)
	restored, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, restored)
	// Native proposal rollback discards the observation and cannot pin the
	// same later genuine first application.
	require.NoError(t, registry.BeginExecution())
	require.NoError(t, owner.BeginBlock(next, nextHash))
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[3], "rolled-back local native fixture result"))
	require.NoError(t, err)
	require.Len(t, owner.registrationApplication.items, 1)
	require.NoError(t, store.RevertToSnapshot(0))
	// A genuine reapplication of the identical item in the same execution
	// does not create a second observation. Roll back that call as well.
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[3], "rolled-back local native fixture result"))
	require.NoError(t, err)
	require.Len(t, owner.registrationApplication.items, 1)
	require.False(t, owner.registrationApplication.failed)
	require.NoError(t, store.RevertToSnapshot(0))
	// An earlier observed but rolled-back native write is not a pending hold.
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(nextHash))
	require.Nil(t, observer.selected)
	owner.EndBlock(false)
	require.Empty(t, owner.registrationApplication.items)
	require.Nil(t, observer.selected)
	require.NoError(t, registry.BeginExecution())
	require.NoError(t, owner.BeginBlock(next, nextHash))
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[0], "local native fixture result"))
	require.NoError(t, err)
	require.Empty(t, owner.registrationApplication.items, "already-applied retry is not a fresh observation")
	applicationOutput, err := destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), legs[3], "later local native fixture result"))
	require.NoError(t, err)
	require.Len(t, owner.registrationApplication.items, 1)
	// The actual native answer exists before the pending first-origin
	// journal is made, and contains only the already known identifiers.
	// These are not first-settled coordinates or a native source handoff.
	require.Len(t, applicationOutput.ReturnData, 3)
	require.Equal(t, []byte(AdminEffectFunctionName), applicationOutput.ReturnData[0])
	require.Equal(t, ids[1], applicationOutput.ReturnData[1])
	require.Empty(t, applicationOutput.OutputAccounts)
	require.Nil(t, observer.selected)
	require.Positive(t, store.JournalLen())
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(hash), ErrRegistrationAckUnavailable)
	require.Nil(t, observer.selected)
	// The actual pending native paths refuse the existing evidence ceiling
	// when it is too small in this component fixture. No record is published.
	limit := owner.args.RecipientEvidenceBytes
	owner.args.RecipientEvidenceBytes = 1
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(nextHash), ErrRegistrationAckUnavailable)
	require.Nil(t, observer.selected)
	owner.args.RecipientEvidenceBytes = limit
	// The exact local retention dependency fails before the account commit.
	observer.retainErr = ErrRegistrationAckUnavailable
	require.ErrorIs(t, owner.PrepareRegistrationApplicationCommit(nextHash), ErrRegistrationAckUnavailable)
	require.Nil(t, observer.selected)
	require.Positive(t, store.JournalLen())
	observer.retainErr = nil
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(nextHash))
	require.Positive(t, store.JournalLen())
	pendingRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, pendingRoot, owner.registrationApplication.pendingRoot)
	require.NotNil(t, observer.selected, "the native selection exists before account commit")
	// This is the actual pending native applied record from the writer above.
	// The local path reader must preserve the pending journal and refuse a
	// budget that can hold its account path but not the data path.
	freshItem := owner.registrationApplication.items[0]
	journalBeforePath := store.JournalLen()
	pathRoot, ap, dp, pathErr := store.ReadRegistrationApplicationPaths(freshItem.key, limit)
	require.NoError(t, pathErr)
	require.Equal(t, pendingRoot, pathRoot)
	require.NotEmpty(t, ap)
	require.NotEmpty(t, dp)
	accountBytes := 0
	for _, node := range ap {
		accountBytes += len(node)
	}
	missingRoot, missingAccount, missingData, pathErr := store.ReadRegistrationApplicationPaths(freshItem.key, accountBytes)
	require.Error(t, pathErr)
	require.Empty(t, missingRoot)
	require.Empty(t, missingAccount)
	require.Empty(t, missingData)
	rootAfterPath, pathErr := store.RootHash()
	require.NoError(t, pathErr)
	require.Equal(t, pendingRoot, rootAfterPath)
	require.Equal(t, journalBeforePath, store.JournalLen())
	heldRef, heldRecords := observer.selected.Snapshot()
	require.NoError(t, owner.PrepareRegistrationApplicationCommit(nextHash))
	retryRef, retryRecords := observer.selected.Snapshot()
	require.Equal(t, heldRef, retryRef)
	require.Equal(t, heldRecords, retryRecords)
	require.ErrorIs(t, owner.registrationApplication.commit(next, nextHash), ErrRegistrationAckUnavailable)
	laterRoot, err := store.Commit()
	require.NoError(t, err)
	require.Equal(t, pendingRoot, laterRoot)
	require.NoError(t, registry.Committed())
	require.NoError(t, owner.registrationApplication.commit(next, nextHash))
	if len(refuseFinalObservation) != 0 && refuseFinalObservation[0] {
		// The account commit has already occurred. Independently losing
		// the local retention dependency at EndBlock must close the
		// execution without publishing a new source or modifying the root.
		authorize := owner.registrationApplication.authorize
		refused := 0
		owner.registrationApplication.authorize = func() error {
			refused++
			return ErrRegistrationAckUnavailable
		}
		owner.EndBlock(true)
		owner.registrationApplication.authorize = authorize
		require.Equal(t, 1, refused)
		require.Empty(t, owner.registrationApplication.items)
		observedRoot, rootErr := store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, laterRoot, observedRoot)
		require.Zero(t, store.JournalLen())
	} else {
		owner.EndBlock(true)
	}
	require.NotEqual(t, root, laterRoot)
	ref, records := observer.selected.Snapshot()
	require.Equal(t, ids[1], ref.Effect)
	require.Equal(t, shard, ref.Shard)
	require.NotEmpty(t, records)
	require.Equal(t, dataRetriever.BlockHeaderUnit, records[0].Unit)
	require.Equal(t, nextHash, records[0].Hash)
	foundRoot := false
	for _, record := range records {
		if record.Unit == dataRetriever.UserAccountsUnit && bytes.Equal(record.Hash, laterRoot) {
			foundRoot = true
		}
	}
	require.True(t, foundRoot, "the actual committed root must be retained")
	// The real local fixture result binds the actual committed S and root.
	// Settlement here is a component boundary, not canonical or live evidence.
	settled := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: nextHash, HeaderNonce: next.Nonce,
		HeaderRound: next.Round, HeaderEpoch: next.Epoch, RootHash: laterRoot}}
	// EndBlock cleared all in-memory acquisition state. An earlier actual
	// final tuple must not mark the new retained source as settled.
	require.Empty(t, owner.registrationApplication.pendingRoot)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, owner.registrationApplication.reconcileCurrentApplicationSettlement(canceled), ErrRegistrationAckUnavailable)
	source.failure = ErrRegistrationAckUnavailable
	require.ErrorIs(t, owner.registrationApplication.reconcileCurrentApplicationSettlement(context.Background()), ErrRegistrationAckUnavailable)
	source.failure = nil
	require.ErrorIs(t, owner.registrationApplication.reconcileCurrentApplicationSettlement(context.Background()), ErrRegistrationAckUnavailable)
	_, stillPending := observer.selected.Snapshot()
	require.Equal(t, records, stillPending)
	// The actual native committed source is now the fixture's finalized
	// tuple. Reopen its exact stored native result, not an inferred history.
	settledRaw, err := mar.Marshal(settled)
	require.NoError(t, err)
	source.headers[string(nextHash)] = next
	source.results[string(nextHash)] = settledRaw
	source.resultEpoch[string(nextHash)] = next.Epoch
	previousInfo := info
	info = holders.NewBlockInfo(nextHash, next.Nonce, laterRoot)
	// Committed current data is already readable, but a first-settled
	// handoff cannot be derived until the exact journal result is retained.
	selection, err = NewRegistrationAckShardSelection(destination, owner, repo, provider)
	require.NoError(t, err)
	current, err := selection.Select(token, ids[1])
	require.NoError(t, err)
	require.Equal(t, laterRoot, current.FinalRoot)
	pendingTarget, err := selection.SelectRetained(context.Background(), token, ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, pendingTarget)
	_, pendingRecords := observer.selected.Snapshot()
	require.Equal(t, records, pendingRecords)
	// A change of the observed finalized tuple between the read and
	// retention must leave the exact pending reference unchanged.
	currentReads = 0
	provider.GetBlockInfoCalled = func() common.BlockInfo {
		currentReads++
		if currentReads > 1 {
			return previousInfo
		}
		return info
	}
	require.ErrorIs(t, owner.registrationApplication.reconcileCurrentApplicationSettlement(context.Background()), ErrRegistrationAckUnavailable)
	_, stillPending = observer.selected.Snapshot()
	require.Equal(t, records, stillPending)
	provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
	require.NoError(t, owner.registrationApplication.reconcileCurrentApplicationSettlement(context.Background()))
	_, records = observer.selected.Snapshot()
	// The original live native settlement callback is still idempotent.
	require.NoError(t, owner.ObserveRegistrationApplicationSettlement([]data.BaseExecutionResultHandler{settled}))
	_, repeated := observer.selected.Snapshot()
	require.Equal(t, records, repeated)
	require.Equal(t, dataRetriever.ExecutionResultsUnit, records[len(records)-1].Unit)
	require.Equal(t, nextHash, records[len(records)-1].Hash)
	// The owning native journal now supplies its exact settled first root.
	// This fixture checks only local DATA, not a sealed role or remote ACK.
	selection, err = NewRegistrationAckShardSelection(destination, owner, repo, provider)
	require.NoError(t, err)
	held, err := selection.SelectRetained(context.Background(), token, ids[1])
	require.NoError(t, err)
	require.Equal(t, ids[1], held.EffectID)
	require.Equal(t, shard, held.Shard)
	require.Equal(t, next.Nonce, held.FinalNonce)
	require.Equal(t, nextHash, held.FinalHash)
	require.Equal(t, laterRoot, held.FinalRoot)
	// The same original held selection is not available against the
	// genuinely earlier native root, which preceded this application.
	// Observe the earlier real tuple, not an invented root or record.
	info = previousInfo
	earlierTarget, err := selection.SelectRetained(context.Background(), token, ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, earlierTarget)
	info = holders.NewBlockInfo(nextHash, next.Nonce, laterRoot)
	recoveredEarlier, err := selection.SelectRetained(context.Background(), token, ids[1])
	require.NoError(t, err)
	require.Equal(t, held, recoveredEarlier)
	// Verify the exact already-written native journal and immutable source
	// under the actual configured observation bound. The smaller local
	// observation budget refuses without changing retained records.
	require.NoError(t, owner.registrationApplication.verifyApplicationRoot(ref, settled, records))
	owner.args.RecipientEvidenceBytes = 1
	require.ErrorIs(t, owner.registrationApplication.verifyApplicationRoot(ref, settled, records), ErrRegistrationAckUnavailable)
	owner.args.RecipientEvidenceBytes = limit
	checkedRef, checkedRecords := observer.selected.Snapshot()
	require.Equal(t, ref, checkedRef)
	require.Equal(t, records, checkedRecords)
	require.Zero(t, store.JournalLen())
	// Both headers and the earlier applied source below were produced in
	// this real native-state fixture. Ordinary local application is not
	// a terminal metachain observation and cannot conclude settlement.
	require.ErrorIs(t, owner.registrationApplication.verifyCurrentTerminal(info, raw, ref, initial), ErrRegistrationAckUnavailable)
	require.ErrorIs(t, owner.registrationApplication.verifyCurrentTerminal(info, nextRaw, ref, initial), ErrRegistrationAckUnavailable)
	require.Zero(t, observer.releaseCalls)
	// Selected old native source bytes are not interchangeable with
	// current-root availability. With the held node unavailable the
	// real producer selection must refuse, despite the current item.
	observer.missingRecord = laterRoot
	unavailableTarget, err := selection.SelectRetained(context.Background(), token, ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, unavailableTarget)
	observer.missingRecord = nil
	recovered, err := selection.SelectRetained(context.Background(), token, ids[1])
	require.NoError(t, err)
	require.Equal(t, held, recovered)
	// Actual retained record payloads only; no handoff encoding or
	// storage overhead is inferred from this component's journal.
	pendingBytes, settledBytes, trieBytes, trieCount := 0, 0, 0, 0
	for _, record := range pendingRecords {
		pendingBytes += len(record.Record)
	}
	for _, record := range records {
		settledBytes += len(record.Record)
		if record.Unit == dataRetriever.UserAccountsUnit {
			trieBytes += len(record.Record)
			trieCount++
		}
	}
	t.Logf("R22_NATIVE_LOCAL_HOLD_MEASURE pendingRecords=%d pendingPayload=%d settledRecords=%d settledPayload=%d trieNodes=%d triePayload=%d resultBytes=%d",
		len(pendingRecords), pendingBytes, len(records), settledBytes, trieCount, trieBytes, len(settledRaw))
	_, err = selection.SelectRetained(context.Background(), token, ids[0])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable, "no original hold for this earlier item")
	_, err = selection.SelectRetained(canceled, token, ids[1])
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	retainedRef, retainedRecords := observer.selected.Snapshot()
	require.Equal(t, ref, retainedRef)
	require.Equal(t, records, retainedRecords)
	require.ErrorIs(t, owner.ObserveRegistrationApplicationDismissal([]data.BaseExecutionResultHandler{settled}), ErrRegistrationAckUnavailable)
	// No remote current authoritative proof is available in this fixture.
	// The actual settled reference remains intact after terminal refusal.
	require.ErrorIs(t, owner.registrationApplication.reconcileTerminal(context.Background()), ErrRegistrationAckUnavailable)
	actualRef, actualRecords := observer.selected.Snapshot()
	require.Equal(t, ref, actualRef)
	require.Equal(t, records, actualRecords)
	// Exercise restart/wake/close with the actual retained local fixture,
	// but no sealed role or remote proof. This is an expected refusal.
	owner.registrationApplication.local = &registrationLocalSource{}
	// The same genuine settled reference remains unavailable without the
	// authenticated native source. No proof or substitute role is supplied.
	_, err = owner.registrationApplication.local.readHeldTerminal(context.Background(), shard, ref, 65536)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, owner.registrationApplication.reconcileTerminalReference(context.Background(), ref), ErrRegistrationAckUnavailable)
	require.ErrorIs(t, owner.registrationApplication.verifyCurrentTerminal(info, nil, ref, nativeRegistrationAppliedSource{}), ErrRegistrationAckUnavailable)
	observedRefusal := make(chan struct{}, 1)
	owner.registrationApplication.authorize = func() error {
		select {
		case observedRefusal <- struct{}{}:
		default:
		}
		return ErrRegistrationAckUnavailable
	}
	worker, err := selection.StartNativeApplicationTerminalObserver()
	require.NoError(t, err)
	require.NotNil(t, worker)
	t.Cleanup(func() { require.NoError(t, worker.Close()) })
	// Wait for the real restart wake to reach the refusing authorization
	// before closing. Otherwise the scheduler may close the worker before
	// it observes anything, leaving the lifecycle behavior untested.
	select {
	case <-observedRefusal:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal observer did not attempt the retained restart read")
	}
	worker.notify()
	// Close cancels the worker. Wait for a real authorization observation
	// first, otherwise the initial wake and cancellation are both ready
	// and the select in run may legitimately choose cancellation.
	select {
	case <-observedRefusal:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal observer did not process a wake")
	}
	require.NoError(t, worker.Close())
	require.NoError(t, worker.Close())
	actualRef, actualRecords = observer.selected.Snapshot()
	require.Equal(t, ref, actualRef)
	require.Equal(t, records, actualRecords)
	account, err = store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	nextValue, err := carrier.readAppliedAccount(account.(state.UserAccountHandler), key)
	require.NoError(t, err)
	require.Equal(t, value, nextValue)
	main, err = args.Trie.Recreate(holders.NewDefaultRootHashesHolder(laterRoot))
	require.NoError(t, err)
	laterAccountProof, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	laterDataProof, _, err := account.(state.UserAccountHandler).DataTrie().(common.Trie).GetProof(key)
	require.NoError(t, err)
	return initial, nativeRegistrationAppliedSource{hash: nextHash, root: laterRoot, value: nextValue, nonce: next.Nonce, accountProof: laterAccountProof, dataProof: laterDataProof}
}
