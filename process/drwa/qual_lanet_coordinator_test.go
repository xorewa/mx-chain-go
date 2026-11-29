package drwa

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/aotSelection"
	"github.com/multiversx/mx-chain-go/process/block/processedMb"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	procMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	commonMock "github.com/multiversx/mx-chain-go/testscommon/common"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/stretchr/testify/require"
)

// The level above ProcessMiniBlock, as run (DEFECTS 24a/25 and Lane E's
// header-time lead): upstream's transaction coordinator, constructed with the
// metachain transactions preprocessor of the lease miniblock world and the
// world's real accounts, on its two paths:
//   - proposer: CreateMbsAndProcessCrossShardTransactionsDstMe over a shard
//     header whose cross miniblock to the metachain is in the miniblock pool;
//   - validator: ProcessBlockTransaction over a body carrying the miniblock.
// Every other collaborator is the stub upstream's own coordinator tests use
// (process/coordinator/process_test.go createMockTransactionCoordinatorArguments).
// No product code is changed; the metablock processor itself is not built.

type lanetCoordinatorResult struct {
	Route            string `json:"route"`
	Path             string `json:"path"`
	Attempt          int    `json:"attempt"`
	Err              string `json:"error"`
	IsDRWA           bool   `json:"error_is_drwa_execution"`
	MiniBlocksOut    int    `json:"miniblocks_returned"`
	TxsAdded         uint32 `json:"txs_added"`
	JournalBefore    int    `json:"journal_len_before"`
	JournalAfter     int    `json:"journal_len_after"`
	IntentStatus     string `json:"intent_status_after"`
	RegistryCount    uint64 `json:"registry_count_after"`
	OrdinaryExecuted bool   `json:"ordinary_transfer_owner_executed"`
}

func lanetCoordinatorFor(t *testing.T, b *lanetBlock, pool *dataRetrieverMock.PoolsHolderMock, infos func() []*data.MiniBlockInfo) process.TransactionCoordinator {
	t.Helper()
	pre, isPre := b.preprocess.(process.PreProcessor)
	require.True(t, isPre)
	execution := containers.NewPreProcessorsContainer()
	require.NoError(t, execution.Add(block.TxBlock, pre))
	proposal := containers.NewPreProcessorsContainer()
	require.NoError(t, proposal.Add(block.TxBlock, pre))
	meta, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	// The block data requester's only part used here: it asks the preprocessor
	// for the body's transactions, as the node's requester does.
	requester := &preprocMocks.BlockDataRequesterStub{
		GetFinalCrossMiniBlockInfoAndRequestMissingCalled: func(data.HeaderHandler) []*data.MiniBlockInfo { return infos() },
		RequestBlockTransactionsCalled: func(body *block.Body) {
			require.Zero(t, pre.RequestBlockTransactions(body), "every transaction of the miniblock is in the pool")
		},
	}
	tc, err := coordinator.NewTransactionCoordinator(coordinator.ArgTransactionCoordinator{
		Hasher:                       integrationtests.TestHasher,
		Marshalizer:                  integrationtests.TestMarshalizer,
		ShardCoordinator:             meta,
		Accounts:                     b.bw.w.store,
		DataPool:                     pool,
		PreProcessors:                execution,
		PreProcessorsProposal:        proposal,
		InterProcessors:              &procMock.InterimProcessorContainerMock{},
		GasHandler:                   &testscommon.GasHandlerStub{},
		FeeHandler:                   &procMock.FeeAccumulatorStub{},
		BlockSizeComputation:         &testscommon.BlockSizeComputationStub{},
		BalanceComputation:           &testscommon.BalanceComputationStub{},
		EconomicsFee:                 &economicsmocks.EconomicsHandlerMock{},
		TxTypeHandler:                &testscommon.TxTypeHandlerMock{},
		TransactionsLogProcessor:     &procMock.TxLogsProcessorStub{},
		EnableEpochsHandler:          enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		EnableRoundsHandler:          &testscommon.EnableRoundsHandlerStub{},
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
		DoubleTransactionsDetector:   &testscommon.DoubleTransactionsDetector{},
		ProcessedMiniBlocksTracker:   &testscommon.ProcessedMiniBlocksTrackerStub{},
		TxExecutionOrderHandler:      &commonMock.TxExecutionOrderHandlerStub{},
		BlockDataRequester:           requester,
		BlockDataRequesterProposal:   requester,
		GasComputation: &testscommon.GasComputationMock{
			AddIncomingMiniBlocksCalled: func(miniBlocks []data.MiniBlockHeaderHandler, _ map[string][]data.TransactionHandler) (int, int, error) {
				return len(miniBlocks) - 1, 0, nil
			},
		},
		AOTSelector: aotSelection.NewDisabledAOTSelector(),
	})
	require.NoError(t, err)
	return tc
}

func (b *lanetBlock) coordinatorState(t *testing.T, res *lanetCoordinatorResult) {
	t.Helper()
	res.IntentStatus = b.r.status()
	res.RegistryCount = b.r.count()
	account, err := b.bw.w.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	raw, _, err := account.(interface {
		RetrieveValue([]byte) ([]byte, uint32, error)
	}).RetrieveValue([]byte("AAA-abcdef"))
	require.NoError(t, err)
	res.OrdinaryExecuted = lanetOwnerIsSuccessor(t, raw)
}

// lanetCoordinatorRun runs the two coordinator paths, each on a freshly built
// world (build), so neither path's state reaches the other: the proposer path
// twice without a revert between (as the coordinator leaves it), and the
// validator path twice from the pre-miniblock accounts, each after
// RequestBlockTransactions as the block processor does for a received body.
func lanetCoordinatorRun(t *testing.T, route string, build func() (*lanetBlock, func())) []*lanetCoordinatorResult {
	t.Helper()
	results := []*lanetCoordinatorResult{}
	for _, path := range []string{"proposer CreateMbsAndProcessCrossShardTransactionsDstMe", "validator ProcessBlockTransaction"} {
		b, beginBlock := build()
		w := b.bw.w
		mbHash, err := core.CalculateHash(integrationtests.TestMarshalizer, integrationtests.TestHasher, b.mb)
		require.NoError(t, err)
		pool := dataRetrieverMock.NewPoolsHolderMock()
		pool.MiniBlocks().Put(mbHash, b.mb, 0)
		infos := func() []*data.MiniBlockInfo {
			return []*data.MiniBlockInfo{{Hash: mbHash, SenderShardID: b.sourceShard, Round: 1}}
		}
		tc := lanetCoordinatorFor(t, b, pool, infos)
		if beginBlock != nil {
			beginBlock()
		}
		body := &block.Body{MiniBlocks: []*block.MiniBlock{b.mb}}
		shardHeader := &block.HeaderV3{ShardID: b.sourceShard, Round: 1, Epoch: w.header.GetEpoch(), ChainID: w.header.GetChainID(),
			MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, SenderShardID: b.sourceShard, ReceiverShardID: core.MetachainShardId, TxCount: uint32(len(b.mb.TxHashes)), Type: block.TxBlock}}}
		metaHeader := &block.MetaBlockV3{Epoch: w.header.GetEpoch(), Round: 2, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
		pre := w.store.JournalLen()
		for attempt := 1; attempt <= 2; attempt++ {
			b.metaNotifier()
			before := w.store.JournalLen()
			res := &lanetCoordinatorResult{Route: route, Path: path, Attempt: attempt, JournalBefore: before}
			var runErr error
			if path == "validator ProcessBlockTransaction" {
				tc.RequestBlockTransactions(body)
				runErr = tc.ProcessBlockTransaction(metaHeader, body, func() time.Duration { return time.Hour })
			} else {
				var mbs block.MiniBlockSlice
				mbs, res.TxsAdded, _, runErr = tc.CreateMbsAndProcessCrossShardTransactionsDstMe(shardHeader, map[string]*processedMb.ProcessedMiniBlockInfo{},
					func() bool { return true }, func() bool { return true }, false, false, process.GasProcessingPolicy{})
				res.MiniBlocksOut = len(mbs)
			}
			res.Err, res.IsDRWA, res.JournalAfter = lanetErr(runErr), runErr != nil && errors.Is(runErr, vm.ErrDRWAExecution), w.store.JournalLen()
			b.coordinatorState(t, res)
			results = append(results, res)
			if path == "validator ProcessBlockTransaction" {
				require.NoError(t, w.store.RevertToSnapshot(pre))
			}
		}
	}
	for _, r := range results {
		out, _ := json.Marshal(r)
		t.Logf("LANET_COORDINATOR %s", out)
	}
	return results
}

func TestQualLanetCoordinatorPaths(t *testing.T) {
	t.Run("control: accepted, refused, ordinary", func(t *testing.T) {
		lanetCoordinatorPinned(t, lanetCoordinatorRun(t, "control", func() (*lanetBlock, func()) { return lanetBlockNew(t, ""), nil }), lanetCoordinatorOK, "")
	})
	t.Run("relayed registration (24a, corrected to a denial on this head)", func(t *testing.T) {
		lanetCoordinatorPinned(t, lanetCoordinatorRun(t, "relayed", func() (*lanetBlock, func()) { return lanetBlockNew(t, "relayed"), nil }), lanetCoordinatorOK, "")
	})
	t.Run("accepted registration pooled without its receipt (DEFECTS 25)", func(t *testing.T) {
		lanetCoordinatorPinned(t, lanetCoordinatorRun(t, "missing receipt", func() (*lanetBlock, func()) {
			b := lanetBlockBuild(t, func(b *lanetBlock) {
				w := b.bw.w
				b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration (no receipt)", w.tx, nil, w.hash})
			})
			delete(b.pool.receipts, string(b.bw.w.hash))
			return b, nil
			// Pinned by Lane T as lanetCoordinatorFatalFirst (the measurement
			// of DEFECTS item 25); with construction C the registration is
			// accepted without its receipt. Moved by Lane E in the commit of
			// the lease's consumer.
		}), lanetCoordinatorOK, "")
	})
	t.Run("missing receipt on the second lease-bound transaction, after an accepted registration (DEFECTS 25)", func(t *testing.T) {
		results := lanetCoordinatorRun(t, "missing receipt after accepted", func() (*lanetBlock, func()) {
			var second []byte
			b := lanetBlockBuild(t, func(b *lanetBlock) {
				r, bw, w := b.r, b.bw, b.bw.w
				b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
				twoCertificates := qualRecordFrame(r.certificates.admission, r.certificates.possession)
				tx, _, hash := bw.sign(lanetRegistrationData(r, twoCertificates), big.NewInt(1000), 60000000, 1, false)
				second = hash
				b.entries = append(b.entries, lanetBlockEntry{"2 lease-bound registration (no receipt)", tx, nil, hash})
			})
			delete(b.pool.receipts, string(second))
			return b, nil
			// Pinned by Lane T as lanetCoordinatorFatalAfterAccepted (DEFECTS
			// item 25); with construction C the second original, without its
			// receipt, is authenticated and then refused for what it is - a
			// frame of two certificates - as an ordinary denial: the first
			// registration stands and the ordinary transaction executes.
		})
		lanetCoordinatorPinned(t, results, lanetCoordinatorOK, "")
		// The second original was DENIED, not registered: exactly the first
		// registration is in the registry (asserted at Lane T's request; the
		// OK case alone does not assert the count).
		for _, r := range results {
			require.Equal(t, uint64(1), r.RegistryCount, "%s %d", r.Path, r.Attempt)
			require.Equal(t, "CONSUMED", r.IntentStatus, "%s %d", r.Path, r.Attempt)
		}
	})
	t.Run("a block before the enforcement round (header-time predicate false)", func(t *testing.T) {
		lanetCoordinatorPinned(t, lanetCoordinatorRun(t, "predicate false", func() (*lanetBlock, func()) {
			b := lanetBlockBuildWith(t, func(b *lanetBlock) {
				w := b.bw.w
				b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
			}, lanetEnforcedAt)
			w := b.bw.w
			return b, func() {
				w.end()
				header := &block.MetaBlockV3{Epoch: lanetEnforcementEpoch, Round: lanetEnforcementRound - 1, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
				impl, isImpl := w.hook.(*hooks.BlockChainHookImpl)
				require.True(t, isImpl)
				install, end, err := impl.BeginDRWAHeaderEvaluationForHeader(header)
				require.NoError(t, err)
				t.Cleanup(end)
				require.NoError(t, install(header))
			}
			// Measured at b14a6f7de2 as the fatal class (DEFECTS item 28);
			// corrected under owner decision 77 rule A: the registration is
			// a denial, the intent stays OPEN, the ordinary transaction runs.
		}), lanetCoordinatorDenied, "")
	})
}

func lanetOwnerIsSuccessor(t *testing.T, raw []byte) bool {
	t.Helper()
	native := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(native, raw))
	return bytes.Equal(native.OwnerAddress, bytes.Repeat([]byte{2}, 32))
}

type lanetCoordinatorKind int

const (
	// The miniblock is processed and the ordinary transaction executes.
	lanetCoordinatorOK lanetCoordinatorKind = iota
	// vm.ErrDRWAExecution on the first transaction: nothing executes.
	lanetCoordinatorFatalFirst
	// vm.ErrDRWAExecution after an accepted registration: the accepted
	// registration's writes stay in the accounts (the coordinator returns
	// before reverting), and the ordinary transaction does not execute.
	lanetCoordinatorFatalAfterAccepted
	// The lease-bound original is a denial: no processing error, the intent
	// stays OPEN, the miniblock is processed and the ordinary transaction
	// executes.
	lanetCoordinatorDenied
)

// lanetCoordinatorPinned pins what the coordinator did on this head.
func lanetCoordinatorPinned(t *testing.T, results []*lanetCoordinatorResult, kind lanetCoordinatorKind, message string) {
	t.Helper()
	require.Len(t, results, 4)
	for _, r := range results {
		proposer := r.Path == "proposer CreateMbsAndProcessCrossShardTransactionsDstMe"
		switch kind {
		case lanetCoordinatorOK:
			require.Empty(t, r.Err, "%s %d", r.Path, r.Attempt)
			require.Equal(t, "CONSUMED", r.IntentStatus, "%s %d", r.Path, r.Attempt)
			require.True(t, r.OrdinaryExecuted, "%s %d", r.Path, r.Attempt)
			if proposer {
				require.Equal(t, 1, r.MiniBlocksOut, "%s %d", r.Path, r.Attempt)
			}
		case lanetCoordinatorDenied:
			require.Empty(t, r.Err, "%s %d", r.Path, r.Attempt)
			require.False(t, r.IsDRWA, "%s %d", r.Path, r.Attempt)
			require.Equal(t, "OPEN", r.IntentStatus, "%s %d", r.Path, r.Attempt)
			require.Zero(t, r.RegistryCount, "%s %d", r.Path, r.Attempt)
			require.True(t, r.OrdinaryExecuted, "%s %d", r.Path, r.Attempt)
			if proposer {
				require.Equal(t, 1, r.MiniBlocksOut, "%s %d", r.Path, r.Attempt)
			}
		case lanetCoordinatorFatalFirst:
			require.True(t, r.IsDRWA, "%s %d", r.Path, r.Attempt)
			require.Equal(t, message, r.Err, "%s %d", r.Path, r.Attempt)
			require.Equal(t, "OPEN", r.IntentStatus, "%s %d", r.Path, r.Attempt)
			require.False(t, r.OrdinaryExecuted, "%s %d", r.Path, r.Attempt)
			require.Equal(t, r.JournalBefore, r.JournalAfter, "%s %d: nothing written", r.Path, r.Attempt)
			require.Zero(t, r.MiniBlocksOut, "%s %d", r.Path, r.Attempt)
		case lanetCoordinatorFatalAfterAccepted:
			require.True(t, r.IsDRWA, "%s %d", r.Path, r.Attempt)
			require.Equal(t, message, r.Err, "%s %d", r.Path, r.Attempt)
			require.Equal(t, "CONSUMED", r.IntentStatus, "%s %d: the accepted registration's writes stay", r.Path, r.Attempt)
			require.False(t, r.OrdinaryExecuted, "%s %d", r.Path, r.Attempt)
			require.Greater(t, r.JournalAfter, r.JournalBefore, "%s %d: the accounts are left changed", r.Path, r.Attempt)
			require.Zero(t, r.MiniBlocksOut, "%s %d", r.Path, r.Attempt)
		}
	}
}
