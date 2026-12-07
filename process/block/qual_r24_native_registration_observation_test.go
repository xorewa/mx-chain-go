package block_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// The block-owner adapter only records native callbacks and refuses the
// independent retention inquiry. It cannot provide any ACK, proof, root,
// selection, or actual registration qualification.
type r24UnavailableRegistrationRetention struct {
	registrationPrecommitOrderObserver
	settlement, dismissal func([]data.BaseExecutionResultHandler) error
	publication           func()
}

func (o *r24UnavailableRegistrationRetention) ObserveRegistrationApplicationSettlement(results []data.BaseExecutionResultHandler) error {
	return o.settlement(results)
}
func (o *r24UnavailableRegistrationRetention) ObserveRegistrationApplicationDismissal(results []data.BaseExecutionResultHandler) error {
	return o.dismissal(results)
}
func (o *r24UnavailableRegistrationRetention) ObserveRegistrationApplicationWriterPublication() {
	o.publication()
}

func TestQualR24NativeRegistrationSettlementAndDismissalHandoff(t *testing.T) {
	cause := errors.New("local retention observation unavailable")
	components, dataComponents, bootstrap, status := createComponentHolderMocks()
	components.EnableEpochsHandlerField = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool {
			return flag == common.AndromedaFlag || flag == common.SupernovaFlag
		},
	}
	hash := []byte("settled header")
	base := &block.BaseExecutionResult{HeaderNonce: 4, HeaderRound: 4,
		HeaderHash: []byte("executed header"), RootHash: []byte("executed root")}
	result := &block.ExecutionResult{BaseExecutionResult: base}
	h := &block.HeaderV3{Nonce: 5, Round: 5, LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: base}, ExecutionResults: []*block.ExecutionResult{result}}
	var settled [][]data.BaseExecutionResultHandler
	var dismissed [][]data.BaseExecutionResultHandler
	var actualNonce uint64
	var actualHash, actualRoot []byte
	dataComponents.BlockChain = &testscommon.ChainHandlerStub{
		SetFinalBlockInfoCalled: func(nonce uint64, hash, root []byte) {
			actualNonce, actualHash, actualRoot = nonce, bytes.Clone(hash), bytes.Clone(root)
		},
	}
	args := CreateMockArguments(components, dataComponents, bootstrap, status)
	args.ForkDetector = &mock.ForkDetectorMock{
		GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return h.Nonce, hash },
	}
	owner := &r24UnavailableRegistrationRetention{
		settlement: func(r []data.BaseExecutionResultHandler) error {
			settled = append(settled, r)
			return cause
		},
		dismissal: func(r []data.BaseExecutionResultHandler) error {
			dismissed = append(dismissed, r)
			return cause
		},
		publication: func() { t.Fatal("settlement may not publish writer data") },
	}
	args.DRWAFinalityImport = owner
	args.AccountsDB[state.UserAccountsState] = &stateMock.AccountsStub{
		IsPruningEnabledCalled: func() bool { return false },
		CancelPruneCalled:      func([]byte, state.TriePruningIdentifier) { t.Fatal("pruning disabled") },
	}
	sp, err := blproc.NewShardProcessor(args)
	require.NoError(t, err)
	sp.UpdateStateStorage(nil, h, hash)
	require.Equal(t, base.HeaderNonce, actualNonce)
	require.Equal(t, base.HeaderHash, actualHash)
	require.Equal(t, base.RootHash, actualRoot)
	require.Len(t, settled, 2)
	require.Equal(t, []data.BaseExecutionResultHandler{result}, settled[0])
	require.Equal(t, base.HeaderHash, settled[1][0].GetHeaderHash())
	require.Equal(t, base.RootHash, settled[1][0].GetRootHash())
	sp.CancelPruneForDismissedExecutionResults([]executionTrack.DismissedBatch{{Results: []data.BaseExecutionResultHandler{result}}})
	require.Equal(t, [][]data.BaseExecutionResultHandler{{result}}, dismissed)
	require.Equal(t, base.RootHash, actualRoot)
}

// The writer notification follows the production saveExecutedData path.
// Omit only the ordinary postprocess cache on the refusal case; no owner
// receives a successful write notification for an unavailable result.
func TestQualR24NativeRegistrationWriterPublicationHandoff(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		t.Run(map[bool]string{false: "published", true: "unavailable"}[unavailable], func(t *testing.T) {
			components, dataComponents, bootstrap, status := createComponentHolderMocks()
			mar := &marshal.GogoProtoMarshalizer{}
			hasher := blake2b.NewBlake2b()
			components.IntMarsh = mar
			components.Hash = hasher
			genesis := &block.Header{RootHash: bytes.Repeat([]byte{6}, 32)}
			genesisHash, err := core.CalculateHash(mar, hasher, genesis)
			require.NoError(t, err)
			previous := &block.Header{Nonce: 1, Round: 1, PrevHash: genesisHash, RootHash: bytes.Repeat([]byte{7}, 32)}
			hash, err := core.CalculateHash(mar, hasher, previous)
			require.NoError(t, err)
			base := &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: previous.Nonce, HeaderRound: previous.Round, RootHash: previous.RootHash}
			result := &block.ExecutionResult{BaseExecutionResult: base}
			h := &block.HeaderV3{Nonce: 2, Round: 2, PrevHash: hash, LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: base}, ExecutionResults: []*block.ExecutionResult{result}}
			chain := createTestBlockchain()
			chain.GetGenesisHeaderCalled = func() data.HeaderHandler { return genesis }
			chain.GetGenesisHeaderHashCalled = func() []byte { return genesisHash }
			chain.GetCurrentBlockHeaderCalled = func() data.HeaderHandler { return previous }
			chain.GetCurrentBlockHeaderHashCalled = func() []byte { return hash }
			dataComponents.BlockChain = chain
			store := initStore()
			store.AddStorer(dataRetriever.ExecutionResultsUnit, generateTestUnit())
			dataComponents.Storage = store
			pools := initDataPool()
			pools.HeadersCalled = func() dataRetriever.HeadersPool {
				return &mock.HeadersCacherStub{GetHeaderByHashCalled: func(actual []byte) (data.HeaderHandler, error) {
					if bytes.Equal(actual, hash) {
						return previous, nil
					}
					return nil, errors.New("ordinary header unavailable")
				}}
			}
			cache := generateTestCache()
			if !unavailable {
				cache.Put(hash, map[block.Type]map[string]data.TransactionHandler{}, 1)
			}
			pools.PostProcessTransactionsCalled = func() storage.Cacher { return cache }
			dataComponents.DataPool = pools
			args := CreateMockArguments(components, dataComponents, bootstrap, status)
			args.ForkDetector = &mock.ForkDetectorMock{}
			// Keep native result matching, but omit the out-of-scope
			// asynchronous scheduler. The real tracker must confirm the
			// actual carried result; no fake successful match is returned.
			tracker, err := executionTrack.NewExecutionResultsTracker(disabled.NewDisabledStateAccessesCollector())
			require.NoError(t, err)
			require.NoError(t, tracker.SetLastNotarizedResult(&block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: genesisHash, RootHash: genesis.RootHash}}))
			added, err := tracker.AddExecutionResult(result)
			require.NoError(t, err)
			require.True(t, added)
			args.ExecutionManager = &processMocks.ExecutionManagerMock{
				CleanOnConsensusReachedCalled:        tracker.CleanOnConsensusReached,
				CleanConfirmedExecutionResultsCalled: tracker.CleanConfirmedExecutionResults,
			}
			args.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
			publications := 0
			args.DRWAFinalityImport = &r24UnavailableRegistrationRetention{
				settlement: func([]data.BaseExecutionResultHandler) error { return errors.New("no independent retention") },
				dismissal:  func([]data.BaseExecutionResultHandler) error { return errors.New("no independent retention") },
				publication: func() {
					publications++
					raw, err := store.Get(dataRetriever.ExecutionResultsUnit, hash)
					require.NoError(t, err)
					expected, err := mar.Marshal(result)
					require.NoError(t, err)
					require.Equal(t, expected, raw)
				},
			}
			sp, err := blproc.NewShardProcessor(args)
			require.NoError(t, err)
			err = sp.CommitBlock(h, &block.Body{})
			if unavailable {
				require.ErrorIs(t, err, process.ErrMissingHeader)
				require.Zero(t, publications)
				_, readErr := store.Get(dataRetriever.ExecutionResultsUnit, hash)
				require.Error(t, readErr)
			} else {
				require.NoError(t, err)
				require.Equal(t, 1, publications)
			}
		})
	}
}
