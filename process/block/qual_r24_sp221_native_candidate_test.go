package block_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	statusMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The coordinator and validator callbacks are labelled ordinary test suppliers;
// the proposal processor, scheduler, chain, tracker, fee/gas owners and tries
// are the native implementations. No regulated transaction or admission is used.
func qualR24SP221Store(t *testing.T, peer, enforcing bool) state.AccountsAdapter {
	t.Helper()
	db := testscommon.NewMemDbMock()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	codec, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	tr, err := trie.NewTrie(&storageManager.StorageManagerStub{
		GetCalled: db.Get, GetFromCurrentEpochCalled: db.Get, PutCalled: db.Put,
		GetStateStatsHandlerCalled: db.GetStateStatsHandler, GetIdentifierCalled: db.GetIdentifier,
	}, codec, hash, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: hash, Marshaller: codec, EnableEpochsHandler: flags, StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	args := state.ArgsAccountsDB{Trie: tr, Hasher: hash, Marshaller: codec, AccountFactory: creator,
		StateAccessesCollector: collector, StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(),
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), AddressConverter: &testscommon.PubkeyConverterMock{}}
	var store state.AccountsAdapter
	if peer {
		args.AccountFactory = factory.NewPeerAccountCreator()
		store, err = state.NewPeerAccountsDB(args)
	} else {
		store, err = state.NewAccountsDB(args)
	}
	require.NoError(t, err)
	if enforcing {
		store.(interface{ EnforceRollbackFailure() }).EnforceRollbackFailure()
	}
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store
}

type qualR24SP221Observation struct {
	header data.HeaderHandler
	hash   []byte
	ends   []bool
}

func (o *qualR24SP221Observation) BeginBlock(h data.HeaderHandler, hash []byte) error {
	o.header, o.hash = h, bytes.Clone(hash)
	return nil
}
func (o *qualR24SP221Observation) EndBlock(committed bool) { o.ends = append(o.ends, committed) }
func (o *qualR24SP221Observation) IsInterfaceNil() bool    { return o == nil }

type qualR24SP221Readback struct {
	userRoot, peerRoot []byte
	result             data.BaseExecutionResultHandler
}

// Run identical ordinary work with rollback status both enabled and disabled.
// The result is compared across both modes, as well as after re-reading stored
// main/data tries. A controlled ordinary error is recovered before execution.
func TestQualR24SP221NativeCandidateCorrespondence(t *testing.T) {
	for _, chainName := range []string{"shard", "meta"} {
		t.Run(chainName, func(t *testing.T) {
			ordinary := qualR24SP221RunCandidate(t, chainName, false, "")
			enforcing := qualR24SP221RunCandidate(t, chainName, true, "")
			require.Equal(t, ordinary, enforcing)
		})
	}
}

// The ordinary supplier fails after the real gas, fee, receipt, result and
// log owners have staged their work. The native candidate must publish no
// partial result, then replay to the same committed state in both modes.
func TestQualR24SP221NativeLateNonAccountFailureRecovery(t *testing.T) {
	for _, chainName := range []string{"shard", "meta"} {
		t.Run(chainName, func(t *testing.T) {
			ordinary := qualR24SP221RunCandidate(t, chainName, false, "", true)
			enforcing := qualR24SP221RunCandidate(t, chainName, true, "", true)
			require.Equal(t, ordinary, enforcing)
		})
	}
}

// Three independent native processors execute the same candidate. Each first
// rejects the same late ordinary operation, then the native executor rebuilds
// and publishes the candidate. Compare the complete execution result as well
// as both account roots; the helper also checks VM, fee, gas, intermediate
// result, receipt, log, epoch and validator readback before returning. This is
// in-process replica evidence, not an authenticated network sync observation.
func TestQualX76SP221ThreeNodeLateFailureRebuild(t *testing.T) {
	for _, chainName := range []string{"shard", "meta"} {
		t.Run(chainName, func(t *testing.T) {
			var first qualR24SP221Readback
			for node := 0; node < 3; node++ {
				var got qualR24SP221Readback
				t.Run(fmt.Sprintf("node-%d", node), func(t *testing.T) {
					got = qualR24SP221RunCandidate(t, chainName, true, "", true)
				})
				if node == 0 {
					first = got
				} else {
					require.Equal(t, first, got, "replicas must rebuild identical native results")
				}
			}
		})
	}
}

// A restoration fault on either native account store is terminal on every
// independent replica. The helper checks the original failure, stop request,
// retained owner error and refusal after local trie recreation.
func TestQualX76SP221ThreeNodeTerminalRestore(t *testing.T) {
	for _, chainName := range []string{"shard", "meta"} {
		t.Run(chainName, func(t *testing.T) {
			for node := 0; node < 3; node++ {
				store := "user"
				if node == 1 {
					store = "peer"
				}
				t.Run(fmt.Sprintf("node-%d/%s", node, store), func(t *testing.T) {
					qualR24SP221RunCandidate(t, chainName, true, store, true)
				})
			}
		})
	}
}

// A failing storage-service reset is a labelled local dependency fault.
// The real processor owns the error composition and the permanent stop latch.
type qualR24SP221ResetFault struct {
	state.AccountsAdapter
	err    error
	resets int
}

func (s *qualR24SP221ResetFault) RevertToSnapshot(snapshot int) error {
	s.resets++
	if s.err != nil {
		return s.err
	}
	return s.AccountsAdapter.RevertToSnapshot(snapshot)
}

func TestQualR24SP221NativeRestorationRefusal(t *testing.T) {
	for _, chainName := range []string{"shard", "meta"} {
		for _, store := range []string{"user", "peer"} {
			t.Run(chainName+"/"+store, func(t *testing.T) {
				qualR24SP221RunCandidate(t, chainName, true, store)
			})
		}
	}
}

func qualR24SP221RunCandidate(t *testing.T, chainName string, enforcing bool, failRestore string, lateFailure ...bool) qualR24SP221Readback {
	t.Helper()
	afterPublication := len(lateFailure) != 0 && lateFailure[0]
	user, peer := qualR24SP221Store(t, false, enforcing), qualR24SP221Store(t, true, enforcing)
	address, validator := bytes.Repeat([]byte{0x24}, 32), bytes.Repeat([]byte{0x21}, 96)
	key := []byte("ordinary-fixture-key")
	u, err := user.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, u.(state.UserAccountHandler).AddToBalance(big.NewInt(10)))
	require.NoError(t, u.(state.UserAccountHandler).SaveKeyValue(key, []byte("initial")))
	require.NoError(t, user.SaveAccount(u))
	fees := postprocess.NewFeeAccumulator()
	var transfer func() error
	var checkTransfer func(bool)
	if chainName == "shard" {
		transfer, checkTransfer = qualR24SP221Transfer(t, user, fees)
	}
	userRoot, err := user.Commit()
	require.NoError(t, err)
	v, err := peer.LoadAccount(validator)
	require.NoError(t, err)
	v.(state.PeerAccountHandler).SetRating(12)
	require.NoError(t, peer.SaveAccount(v))
	peerRoot, err := peer.Commit()
	require.NoError(t, err)

	var chain data.ChainHandler
	var genesis, header data.HeaderHandler
	var baseHash, candidateHash []byte
	var initialResult data.BaseExecutionResultHandler
	base := &block.BaseExecutionResult{HeaderHash: baseHash, RootHash: userRoot}
	if chainName == "shard" {
		chain, err = blockchain.NewBlockChain(&statusMock.AppStatusHandlerStub{})
		genesis = &block.HeaderV3{}
		header = &block.HeaderV3{Nonce: 1, Round: 2, PrevHash: baseHash}
		initialResult = &block.ExecutionResult{BaseExecutionResult: base, AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0)}
	} else {
		chain, err = blockchain.NewMetaChain(&statusMock.AppStatusHandlerStub{})
		genesis = &block.MetaBlockV3{}
		header = &block.MetaBlockV3{Nonce: 1, Round: 2, PrevHash: baseHash}
		initialResult = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: base, ValidatorStatsRootHash: peerRoot, AccumulatedFeesInEpoch: big.NewInt(11), DevFeesInEpoch: big.NewInt(2)},
			AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0)}
	}
	require.NoError(t, err)
	baseHash, err = core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), genesis)
	require.NoError(t, err)
	base.HeaderHash = baseHash
	require.NoError(t, header.SetPrevHash(baseHash))
	candidateHash, err = core.CalculateHash(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), header)
	require.NoError(t, err)
	require.NoError(t, chain.SetGenesisHeader(genesis))
	chain.SetGenesisHeaderHash(baseHash)
	chain.SetLastExecutionInfo(genesis, initialResult)

	gas, err := preprocess.NewGasComputation(&economicsmocks.EconomicsHandlerMock{}, &testscommon.TxTypeHandlerMock{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub())
	require.NoError(t, err)
	observer := &qualR24SP221Observation{}
	status := statusHandler.NewProcessStatusHandler()
	stores := map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: user, state.PeerAccountsState: peer}
	resetError := errors.New("synthetic storage restoration unavailable")
	userReset, peerReset := &qualR24SP221ResetFault{AccountsAdapter: user}, &qualR24SP221ResetFault{AccountsAdapter: peer}
	if failRestore == "user" {
		userReset.err = resetError
	}
	if failRestore == "peer" {
		peerReset.err = resetError
	}
	if failRestore != "" {
		stores[state.UserAccountsState], stores[state.PeerAccountsState] = userReset, peerReset
	}
	stop := make(chan endProcess.ArgEndProcess, 1)
	vmContainer := &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
		return &qualF3ConfiguredVM{&mock.VMExecutionHandlerStub{}}, nil
	}}

	var processor process.BlockProcessor
	var attempts int
	ordinaryFailure := errors.New("ordinary fixture declined")
	var fail = true
	var busyErr error
	publication := qualR24SP221NewPublication(t, user, peer, chainName)
	coordinator := &testscommon.TransactionCoordinatorMock{
		CreateBlockStartedCalled:          publication.owner.CreateBlockStarted,
		GetAllIntermediateTxsCalled:       publication.owner.GetAllIntermediateTxs,
		GetCreatedInShardMiniBlocksCalled: publication.owner.GetCreatedInShardMiniBlocks,
		CreatePostProcessMiniBlocksCalled: publication.owner.CreatePostProcessMiniBlocks,
		ProcessBlockTransactionCalled: func(h data.HeaderHandler, b *block.Body, _ func() time.Duration) error {
			attempts++
			// A competing ordinary processing request cannot enter the work
			// owner while this exact candidate is executing.
			_, busyErr = processor.ProcessBlockProposal(h, candidateHash, b)
			a, e := user.LoadAccount(address)
			if e != nil {
				return e
			}
			acc := a.(state.UserAccountHandler)
			if e = acc.AddToBalance(big.NewInt(7)); e != nil {
				return e
			}
			if e = acc.SaveKeyValue(key, []byte("completed")); e != nil {
				return e
			}
			if e = user.SaveAccount(a); e != nil {
				return e
			}
			if transfer != nil {
				if e = transfer(); e != nil {
					return e
				}
			}
			if publication.executeVM != nil {
				output, vmErr := publication.executeVM()
				if vmErr != nil {
					return vmErr
				}
				if output == nil {
					return errors.New("ordinary VM output missing")
				}
				publication.vmOutputs = append(publication.vmOutputs, output)
			}
			if fail && !afterPublication {
				return ordinaryFailure
			}
			gas.Init()
			gas.SetGasProvided(21, []byte("ordinary-work"))
			gas.SetGasRefunded(4, []byte("ordinary-work"))
			gas.SetGasPenalized(2, []byte("ordinary-work"))
			fees.ProcessTransactionFee(big.NewInt(9), big.NewInt(2), []byte("ordinary-work"))
			if err := publication.populate(); err != nil {
				return err
			}
			if fail && afterPublication {
				return ordinaryFailure
			}
			return nil
		},
		CreateReceiptsHashCalled: publication.owner.CreateReceiptsHash,
	}
	publication.TransactionCoordinatorMock = coordinator
	if chainName == "shard" {
		c, d, b, s := createComponentHolderMocks()
		c.ProcessStatusHandlerField = status
		c.ChanStopNode = stop
		d.BlockChain = chain
		d.DataPool = publication.pool
		args := CreateMockArguments(c, d, b, s)
		args.AccountsDB, args.TxCoordinator, args.FeeHandler, args.GasHandler, args.DRWAFinalityImport = stores, publication, fees, gas, observer
		args.TxExecutionOrderHandler = publication.order
		if enforcing {
			args.VmContainer = vmContainer
		}
		processor, err = blproc.NewShardProcessor(args)
	} else {
		c, d, b, s := createMockComponentHolders()
		c.ProcessStatusHandlerField = status
		c.ChanStopNode = stop
		d.BlockChain = chain
		d.DataPool = publication.pool
		args := createMockMetaArguments(c, d, b, s)
		args.AccountsDB, args.TxCoordinator, args.FeeHandler, args.GasHandler, args.DRWAFinalityImport = stores, publication, fees, gas, observer
		args.TxExecutionOrderHandler = publication.order
		args.ValidatorStatisticsProcessor = &testscommon.ValidatorStatisticsProcessorStub{
			UpdatePeerStateV3Called: func(h data.MetaHeaderHandler, _ data.MetaExecutionResultHandler) ([]byte, error) {
				a, e := peer.LoadAccount(validator)
				if e != nil {
					return nil, e
				}
				p := a.(state.PeerAccountHandler)
				p.AddToAccumulatedFees(big.NewInt(5))
				p.IncreaseValidatorSuccessRate(1)
				if e = peer.SaveAccount(p); e != nil {
					return nil, e
				}
				return peer.RootHash()
			},
		}
		if enforcing {
			args.VmContainer = vmContainer
		}
		processor, err = blproc.NewMetaProcessor(args)
	}
	require.NoError(t, err)
	body := &block.Body{}
	read := func(wantRoot []byte, wantValue string, wantBalance int64) {
		t.Helper()
		actual, e := user.RootHash()
		require.NoError(t, e)
		require.Equal(t, wantRoot, actual)
		require.Zero(t, user.JournalLen())
		a, e := user.GetExistingAccount(address)
		require.NoError(t, e)
		require.Equal(t, big.NewInt(wantBalance), a.(state.UserAccountHandler).GetBalance())
		value, _, e := a.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, e)
		require.Equal(t, []byte(wantValue), value)
	}
	result, err := processor.ProcessBlockProposal(header, candidateHash, body)
	require.ErrorIs(t, err, ordinaryFailure)
	require.Nil(t, result)
	require.ErrorIs(t, busyErr, process.ErrBlockProcessorBusy)
	require.Equal(t, []bool{false}, observer.ends)
	_, cachedErr := common.GetCachedIntermediateTxs(publication.cache, candidateHash)
	require.ErrorIs(t, cachedErr, common.ErrMissingCachedTransactions)
	if failRestore != "" {
		require.ErrorIs(t, err, resetError)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		var marker interface{ BlockRollbackFailed() }
		require.ErrorAs(t, err, &marker)
		require.Equal(t, 1, userReset.resets)
		require.Equal(t, 1, peerReset.resets)
		select {
		case event := <-stop:
			require.Equal(t, common.DRWAExecutionFailure, event.Reason)
		default:
			t.Fatal("failed restore must request stop")
		}
		// Even after availability is returned, the same processor cannot
		// perform further work or commit; no automatic resume is presumed.
		userReset.err, peerReset.err = nil, nil
		for _, entry := range qualSP221Entries {
			require.ErrorIs(t, entry.call(processor), resetError, entry.name)
		}
		require.ErrorIs(t, processor.CommitBlockProposalState(header, candidateHash), resetError)
		require.Equal(t, 1, attempts)
		require.Equal(t, 1, userReset.resets)
		require.Equal(t, 1, peerReset.resets)
		require.Empty(t, stop)
		require.Equal(t, initialResult, chain.GetLastExecutionResult())
		// Diagnostic readback from the retained committed root; the stop
		// latch remains on the old processor, not an authorization to resume.
		require.NoError(t, user.RecreateTrie(holders.NewDefaultRootHashesHolder(userRoot)))
		read(userRoot, "initial", 10)
		if checkTransfer != nil {
			checkTransfer(false)
		}
		require.NoError(t, peer.RecreateTrie(holders.NewDefaultRootHashesHolder(peerRoot)))
		_, retryErr := processor.ProcessBlockProposal(header, candidateHash, body)
		require.ErrorIs(t, retryErr, resetError)
		require.Equal(t, 1, attempts)
		return qualR24SP221Readback{}
	}
	require.Empty(t, stop)
	read(userRoot, "initial", 10)
	if checkTransfer != nil {
		checkTransfer(false)
	}
	root, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerRoot, root)
	require.Zero(t, peer.JournalLen())
	require.Equal(t, 1, attempts)

	fail = false
	tracker, err := executionTrack.NewExecutionResultsTracker(stateDisabled.NewDisabledStateAccessesCollector())
	require.NoError(t, err)
	require.NoError(t, tracker.SetLastNotarizedResult(initialResult))
	headers := cache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{})
	require.NoError(t, headers.AddOrReplace(cache.HeaderBodyPair{Header: header, HeaderHash: candidateHash, Body: body}))
	completion := make(chan uint64, 1)
	executor, err := asyncExecution.NewHeadersExecutor(asyncExecution.ArgsHeadersExecutor{
		BlocksCache: headers, ExecutionTracker: tracker, BlockProcessor: processor, BlockChain: chain,
		SignalProcessCompletionChan: completion, RollbackFailureEnforced: &enforcing,
	})
	require.NoError(t, err)
	executor.StartExecution()
	defer func() { require.NoError(t, executor.Close()) }()
	select {
	case n := <-completion:
		require.Equal(t, uint64(1), n)
	case <-time.After(10 * time.Second):
		t.Fatal("native candidate did not finish")
	}
	executor.PauseExecution()
	require.NoError(t, executor.Close())
	require.Equal(t, 2, attempts)
	require.ErrorIs(t, busyErr, process.ErrBlockProcessorBusy)
	require.Equal(t, []bool{false, true}, observer.ends)
	require.Equal(t, header, observer.header)
	require.Equal(t, candidateHash, observer.hash)
	require.Empty(t, completion)

	result, err = tracker.GetPendingExecutionResultByHash(candidateHash)
	require.NoError(t, err)
	require.Equal(t, result, chain.GetLastExecutionResult())
	publication.verify(t, candidateHash, result)
	require.Equal(t, candidateHash, result.GetHeaderHash())
	require.Equal(t, uint64(1), result.GetHeaderNonce())
	require.Equal(t, uint64(2), result.GetHeaderRound())
	require.Equal(t, uint64(15), result.GetGasUsed())
	nonce, hash, committed := chain.GetLastExecutedBlockInfo()
	require.Equal(t, uint64(1), nonce)
	require.Equal(t, candidateHash, hash)
	require.Equal(t, result.GetRootHash(), committed)
	require.NotEqual(t, userRoot, committed)
	read(committed, "completed", 17)
	if checkTransfer != nil {
		checkTransfer(true)
	}

	newPeer, err := peer.RootHash()
	require.NoError(t, err)
	if chainName == "meta" {
		r := result.(*block.MetaExecutionResult)
		require.Equal(t, big.NewInt(9), r.AccumulatedFees)
		require.Equal(t, big.NewInt(2), r.DeveloperFees)
		require.Equal(t, big.NewInt(20), r.GetAccumulatedFeesInEpoch())
		require.Equal(t, big.NewInt(4), r.GetDevFeesInEpoch())
		require.Equal(t, newPeer, r.GetValidatorStatsRootHash())
		require.NotEqual(t, peerRoot, newPeer)
		require.Equal(t, core.MetachainShardId, header.GetShardID())
	} else {
		r := result.(*block.ExecutionResult)
		require.Equal(t, big.NewInt(9), r.AccumulatedFees)
		require.Equal(t, big.NewInt(2), r.DeveloperFees)
		require.Equal(t, peerRoot, newPeer)
	}
	require.NoError(t, user.RecreateTrie(holders.NewDefaultRootHashesHolder(userRoot)))
	read(userRoot, "initial", 10)
	if checkTransfer != nil {
		checkTransfer(false)
	}
	require.NoError(t, user.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
	read(committed, "completed", 17)
	if checkTransfer != nil {
		checkTransfer(true)
	}
	require.NoError(t, peer.RecreateTrie(holders.NewDefaultRootHashesHolder(newPeer)))
	p, err := peer.GetExistingAccount(validator)
	require.NoError(t, err)
	require.Equal(t, uint32(12), p.(state.PeerAccountHandler).GetRating())
	expectedFees := int64(0)
	if chainName == "meta" {
		expectedFees = 5
	}
	require.Equal(t, big.NewInt(expectedFees), p.(state.PeerAccountHandler).GetAccumulatedFees())
	require.Zero(t, peer.JournalLen())
	return qualR24SP221Readback{committed, newPeer, result}
}
