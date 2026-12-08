package block_test

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmcommonBuiltInFunctions "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	drwaTime "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
)

// Differential tests for the header-time step that the candidate adds to the
// ordinary block-proposal entries:
//   process/block/shardblockProposal.go:334-339 and
//   process/block/metablockProposal.go:365-375, via
//   process/block/evaluatedHeaderTime.go:8-25 and
//   process/smartContract/hooks/evaluatedHeaderTime.go:90-219.
//
// The oracle is the approved upstream baseline 5123176d1f:
//   shard  process/block/shardblockProposal.go:307-427
//          (busy 322-325, notifiers 327-329, type checks 331-339,
//          journal 348-351, IsDataPreparedForProcessing 369-372,
//          SetCurrentHeader 384-387, ProcessBlockTransaction 401-408,
//          success 426),
//   meta   process/block/metablockProposal.go:338-480
//          (busy 353-356, notifiers 358-360, type checks 362-370,
//          journal 379-386, SetCurrentHeader 405-408,
//          ProcessBlockTransaction 441-448),
//   hook   process/smartContract/hooks/blockChainHook.go:884-899
//          (SetCurrentHeader) and 1013-1020 (Close).
//
// Every case is run with the actual BlockChainHookImpl in four
// constructions; only the header-time adapter differs between them. The
// native result (error, result nil-ness, call trace, hook header state,
// processStatusHandler idle state) must be identical in all four and equal
// to the upstream outcome cited for the case.

type qualClaudeG2Mode string

const (
	// Hook without a hasher: drwaTime is nil and SetCurrentHeader is the
	// upstream body (hooks/evaluatedHeaderTime.go:51-54).
	qualClaudeG2NoTimeOwner qualClaudeG2Mode = "no_time_owner"
	// Production DRWA-off deployment: the hasher is always passed, the
	// activation predicate is nil (factory/processing/blockProcessorCreator.go:1585-1589).
	qualClaudeG2DRWAOff qualClaudeG2Mode = "drwa_off"
	// DRWA deployment, block before activation (predicate false).
	qualClaudeG2Before qualClaudeG2Mode = "drwa_on_before_activation"
	// DRWA deployment, enforced block (predicate true), ordinary content.
	qualClaudeG2Enforced qualClaudeG2Mode = "drwa_on_enforced"
)

var qualClaudeG2Modes = []qualClaudeG2Mode{qualClaudeG2NoTimeOwner, qualClaudeG2DRWAOff, qualClaudeG2Before, qualClaudeG2Enforced}

var (
	errQualClaudeG2EpochStart = errors.New("G2 epoch start header unavailable")
	errQualClaudeG2Execute    = errors.New("G2 ordinary transaction processing failure")
	errQualClaudeG2Prepared   = errors.New("G2 block data not prepared")
)

type qualClaudeG2HookState struct {
	Nonce, Round, TimeStampMs uint64
	Epoch                     uint32
	EpochStartNonce           uint64
}

type qualClaudeG2Status struct {
	common.ProcessStatusHandler
	h *qualClaudeG2Harness
}

func (s *qualClaudeG2Status) TrySetBusy(reason string) bool {
	ok := s.ProcessStatusHandler.TrySetBusy(reason)
	if ok {
		s.h.record("busy")
	} else {
		s.h.record("busy_refused")
	}
	return ok
}

func (s *qualClaudeG2Status) SetIdle() {
	s.h.record("idle")
	s.ProcessStatusHandler.SetIdle()
}

type qualRev17RequestEpochObserver struct {
	process.RequestHandler
	h *qualClaudeG2Harness
}

func (r *qualRev17RequestEpochObserver) SetEpoch(epoch uint32) {
	if r.h.traceRequestEpoch {
		r.h.record(fmt.Sprintf("request_epoch:%d", epoch))
	}
	r.RequestHandler.SetEpoch(epoch)
}

type qualClaudeG2Harness struct {
	t                 *testing.T
	locus             string
	mode              qualClaudeG2Mode
	traceRequestEpoch bool

	hook      *hooks.BlockChainHookImpl
	status    common.ProcessStatusHandler
	processor process.BlockProcessor

	mut             sync.Mutex
	trace           []string
	coordinates     []string
	fail            string
	duringErr       error
	duringCtx       bool
	duringInstalled bool
	executeHold     chan struct{}
	executeIn       chan struct{}
	onExecute       func()
	typedExecute    func() error
}

func (h *qualClaudeG2Harness) record(event string) {
	h.mut.Lock()
	h.trace = append(h.trace, event)
	h.mut.Unlock()
}

func (h *qualClaudeG2Harness) failure() string {
	h.mut.Lock()
	defer h.mut.Unlock()
	return h.fail
}

func qualClaudeG2Flags() *enableEpochsHandlerMock.EnableEpochsHandlerStub {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.SupernovaFlag
	}
	return flags
}

func qualClaudeG2NewHook(t *testing.T, h *qualClaudeG2Harness, mode qualClaudeG2Mode) *hooks.BlockChainHookImpl {
	datapool := dataRetrieverMock.NewPoolsHolderMock()
	args := hooks.ArgBlockChainHook{
		Accounts:       &stateMock.AccountsStub{},
		PubkeyConv:     testscommon.NewPubkeyConverterMock(32),
		StorageService: &storageStubs.ChainStorerStub{},
		BlockChain: &testscommon.ChainHandlerStub{
			GetGenesisHeaderCalled: func() data.HeaderHandler { return &block.HeaderV3{Nonce: 0, Round: 0} },
		},
		ShardCoordinator:      mock.NewOneShardCoordinatorMock(),
		Marshalizer:           &mock.MarshalizerMock{},
		Uint64Converter:       &mock.Uint64ByteSliceConverterMock{},
		BuiltInFunctions:      vmcommonBuiltInFunctions.NewBuiltInFunctionContainer(),
		NFTStorageHandler:     &testscommon.SimpleNFTStorageHandlerStub{},
		GlobalSettingsHandler: &testscommon.ESDTGlobalSettingsHandlerStub{},
		DataPool:              datapool,
		CompiledSCPool:        datapool.SmartContracts(),
		EpochNotifier:         &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandler:   qualClaudeG2Flags(),
		NilCompiledSCStore:    true,
		EnableEpochs: config.EnableEpochs{
			DoNotReturnOldBlockInBlockchainHookEnableEpoch: math.MaxUint32,
		},
		GasSchedule:              testscommon.NewGasScheduleNotifierMock(make(map[string]map[string]uint64)),
		Counter:                  &testscommon.BlockChainHookCounterStub{},
		MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger: &testscommon.EpochStartTriggerStub{
			LastCommitedEpochStartHdrCalled: func() (data.HeaderHandler, error) {
				return nil, errQualClaudeG2EpochStart
			},
		},
		RoundHandler: &testscommon.RoundHandlerMock{},
	}
	if mode != qualClaudeG2NoTimeOwner {
		args.Hasher = blake2b.NewBlake2b()
	}
	switch mode {
	case qualClaudeG2Before, qualClaudeG2Enforced:
		enforced := mode == qualClaudeG2Enforced
		args.DRWAHeaderTimeEnabledAt = func(epoch uint32, round uint64) bool {
			h.mut.Lock()
			h.coordinates = append(h.coordinates, fmt.Sprintf("%d/%d", epoch, round))
			h.mut.Unlock()
			return enforced
		}
	}
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	require.Equal(t, mode == qualClaudeG2Before || mode == qualClaudeG2Enforced, hook.DRWAHeaderTimeBound())
	return hook
}

// The previous block, installed natively before the proposal under test.
func qualClaudeG2Previous(locus string) data.HeaderHandler {
	if locus == "meta" {
		return &block.MetaBlockV3{Nonce: 77, Round: 770, TimestampMs: 1_700_000_000_000}
	}
	return &block.HeaderV3{Nonce: 77, Round: 770, TimestampMs: 1_700_000_000_000}
}

func qualClaudeG2MetaHeader(nonce, round uint64, epoch uint32) *block.MetaBlockV3 {
	return &block.MetaBlockV3{
		Nonce: nonce, Round: round, Epoch: epoch, TimestampMs: 1_700_000_006_000,
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
			AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0),
		}},
	}
}

// The ordinary proposal for the locus; epoch 1 makes the native installer
// query the epoch start trigger (hooks/blockChainHook.go:950-997).
func qualClaudeG2Header(locus string, epoch uint32) data.HeaderHandler {
	if locus == "meta" {
		return qualClaudeG2MetaHeader(1, 420, epoch)
	}
	return &block.HeaderV3{Nonce: 1, Round: 420, Epoch: epoch, TimestampMs: 1_700_000_006_000}
}

func qualClaudeG2NewHarness(t *testing.T, locus string, mode qualClaudeG2Mode) *qualClaudeG2Harness {
	h := &qualClaudeG2Harness{t: t, locus: locus, mode: mode}
	h.hook = qualClaudeG2NewHook(t, h, mode)
	require.NoError(t, h.hook.SetCurrentHeader(qualClaudeG2Previous(locus)))
	h.status = statusHandler.NewProcessStatusHandler()
	status := &qualClaudeG2Status{ProcessStatusHandler: h.status, h: h}

	executeCalled := func(header data.HeaderHandler, _ *block.Body, _ func() time.Duration) error {
		h.record("execute")
		context, err := h.hook.EvaluatedHeaderTimeContext()
		installed := header.GetNonce() == h.hook.CurrentNonce() && header.GetRound() == h.hook.CurrentRound()
		h.mut.Lock()
		h.duringErr, h.duringCtx, h.duringInstalled = err, context != nil, installed
		hold, in, onExecute, typedExecute := h.executeHold, h.executeIn, h.onExecute, h.typedExecute
		h.mut.Unlock()
		if onExecute != nil {
			onExecute()
		}
		if in != nil {
			close(in)
		}
		if hold != nil {
			<-hold
		}
		if h.failure() == "execute" {
			return errQualClaudeG2Execute
		}
		if typedExecute != nil {
			return typedExecute()
		}
		return nil
	}
	preparedCalled := func(func() time.Duration) error {
		if h.failure() == "prepared" {
			return errQualClaudeG2Prepared
		}
		return nil
	}
	journal := func() int {
		if h.failure() == "journal" {
			return 1
		}
		return 0
	}
	withJournal := func(adapters map[state.AccountsDbIdentifier]state.AccountsAdapter) map[state.AccountsDbIdentifier]state.AccountsAdapter {
		out := make(map[state.AccountsDbIdentifier]state.AccountsAdapter, len(adapters))
		for id, adapter := range adapters {
			stub, ok := adapter.(*stateMock.AccountsStub)
			require.True(t, ok)
			clone := *stub
			if id == state.UserAccountsState {
				clone.JournalLenCalled = journal
			}
			out[id] = &clone
		}
		return out
	}
	withCoordinator := func(coordinator process.TransactionCoordinator) process.TransactionCoordinator {
		stub, ok := coordinator.(*testscommon.TransactionCoordinatorMock)
		require.True(t, ok)
		clone := *stub
		clone.ProcessBlockTransactionCalled = executeCalled
		clone.IsDataPreparedForProcessingCalled = preparedCalled
		return &clone
	}

	var err error
	if locus == "shard" {
		coreComponents, dataComponents, bootstrap, statusComponents := createComponentHolderMocks()
		coreComponents.ProcessStatusHandlerField = status
		coreComponents.RoundNotifierField = &epochNotifier.RoundNotifierStub{CheckRoundCalled: func(data.HeaderHandler) { h.record("round") }}
		coreComponents.EpochNotifierField = &epochNotifier.EpochNotifierStub{CheckEpochCalled: func(data.HeaderHandler) { h.record("epoch") }}
		args := CreateMockArguments(coreComponents, dataComponents, bootstrap, statusComponents)
		args.BlockChainHook = h.hook
		args.RequestHandler = &qualRev17RequestEpochObserver{RequestHandler: args.RequestHandler, h: h}
		args.AccountsDB = withJournal(args.AccountsDB)
		args.TxCoordinator = withCoordinator(args.TxCoordinator)
		h.processor, err = blproc.NewShardProcessor(args)
	} else {
		coreComponents, dataComponents, bootstrap, statusComponents := createMockComponentHolders()
		coreComponents.ProcessStatusHandlerField = status
		coreComponents.RoundNotifierField = &epochNotifier.RoundNotifierStub{CheckRoundCalled: func(data.HeaderHandler) { h.record("round") }}
		coreComponents.EpochNotifierField = &epochNotifier.EpochNotifierStub{CheckEpochCalled: func(data.HeaderHandler) { h.record("epoch") }}
		last := qualClaudeG2MetaHeader(0, 0, 0)
		dataComponents.BlockChain = &testscommon.ChainHandlerStub{
			GetLastExecutionResultCalled: func() data.BaseExecutionResultHandler {
				return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
					AccumulatedFeesInEpoch: big.NewInt(10), DevFeesInEpoch: big.NewInt(10)}}
			},
			GetLastExecutedBlockHeaderCalled: func() data.HeaderHandler { return last },
		}
		args := createMockMetaArguments(coreComponents, dataComponents, bootstrap, statusComponents)
		args.BlockChainHook = h.hook
		args.RequestHandler = &qualRev17RequestEpochObserver{RequestHandler: args.RequestHandler, h: h}
		args.AccountsDB = withJournal(args.AccountsDB)
		args.TxCoordinator = withCoordinator(args.TxCoordinator)
		h.processor, err = blproc.NewMetaProcessor(args)
	}
	require.NoError(t, err)
	return h
}

func (h *qualClaudeG2Harness) hookState() qualClaudeG2HookState {
	return qualClaudeG2HookState{
		Nonce: h.hook.CurrentNonce(), Round: h.hook.CurrentRound(), Epoch: h.hook.CurrentEpoch(),
		TimeStampMs: h.hook.CurrentTimeStampMs(), EpochStartNonce: h.hook.EpochStartBlockNonce(),
	}
}

type qualClaudeG2Observation struct {
	Err         string
	ResultNil   bool
	Trace       []string
	HookAfter   qualClaudeG2HookState
	IdleAfter   bool
	duringErr   error
	duringCtx   bool
	installed   bool
	afterErr    error
	coordinates []string
	rawErr      error
}

func (h *qualClaudeG2Harness) run(fail string, header data.HeaderHandler, body data.BodyHandler) qualClaudeG2Observation {
	h.mut.Lock()
	h.trace, h.coordinates, h.fail, h.duringErr, h.duringCtx, h.duringInstalled = nil, nil, fail, nil, false, false
	h.mut.Unlock()
	result, err := h.processor.ProcessBlockProposal(header, []byte("G2-header-hash"), body)
	_, afterErr := h.hook.EvaluatedHeaderTimeContext()
	h.mut.Lock()
	defer h.mut.Unlock()
	observation := qualClaudeG2Observation{
		ResultNil: result == nil, Trace: append([]string(nil), h.trace...), HookAfter: h.hookState(),
		IdleAfter: h.status.IsIdle(), duringErr: h.duringErr, duringCtx: h.duringCtx, installed: h.duringInstalled, afterErr: afterErr,
		coordinates: append([]string(nil), h.coordinates...), rawErr: err,
	}
	if err != nil {
		observation.Err = err.Error()
	}
	return observation
}

type qualClaudeG2Case struct {
	name    string
	fail    string
	header  func(locus string) data.HeaderHandler
	body    data.BodyHandler
	busy    bool
	want    error
	trace   []string
	install bool // header is installed in the hook at return (upstream)
	reached bool // the candidate's header-time step is reached
	execute bool // ProcessBlockTransaction is reached
	// candidate list is non-empty (meta: MetaHeaderHandler + *block.Body)
	candidate func(locus string) bool
}

func qualClaudeG2Cases() []qualClaudeG2Case {
	always := func(string) bool { return true }
	return []qualClaudeG2Case{
		{name: "success", header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 0) }, body: &block.Body{},
			trace: []string{"busy", "round", "epoch", "execute", "idle"}, install: true, reached: true, execute: true, candidate: always},
		{name: "journal_dirty_before_install", fail: "journal", header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 0) }, body: &block.Body{},
			want: process.ErrAccountStateDirty, trace: []string{"busy", "round", "epoch", "idle"}, reached: true, candidate: always},
		{name: "native_install_error", header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 1) }, body: &block.Body{},
			want: errQualClaudeG2EpochStart, trace: []string{"busy", "round", "epoch", "idle"}, reached: true, candidate: always},
		{name: "execution_error_after_install", fail: "execute", header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 0) }, body: &block.Body{},
			want: errQualClaudeG2Execute, trace: []string{"busy", "round", "epoch", "execute", "idle"}, install: true, reached: true, execute: true, candidate: always},
		{name: "wrong_header_type", header: func(l string) data.HeaderHandler {
			if l == "meta" {
				return &block.HeaderV3{Nonce: 1, Round: 420, TimestampMs: 1_700_000_006_000}
			}
			return qualClaudeG2MetaHeader(1, 420, 0)
		}, body: &block.Body{}, want: process.ErrWrongTypeAssertion, trace: []string{"busy", "round", "epoch", "idle"}, reached: true,
			candidate: func(l string) bool { return l == "shard" }},
		{name: "processor_busy", busy: true, header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 0) }, body: &block.Body{},
			want: process.ErrBlockProcessorBusy, trace: []string{"busy_refused"}},
		{name: "nil_header", header: func(string) data.HeaderHandler { return nil }, body: &block.Body{}, want: process.ErrNilBlockHeader},
		{name: "nil_body", header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 0) }, body: nil, want: process.ErrNilBlockBody},
		{name: "legacy_header", header: func(l string) data.HeaderHandler {
			if l == "meta" {
				return &block.MetaBlock{Nonce: 42}
			}
			return &block.Header{Nonce: 42}
		}, body: &block.Body{}, want: process.ErrInvalidHeader},
	}
}

// The upstream outcome for each case and the per-mode header-time step
// evidence, for every reachable ordinary-input path.
func TestQualClaudeG2HeaderTimeOrdinaryEquivalence(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		for _, tc := range qualClaudeG2Cases() {
			t.Run(locus+"/"+tc.name, func(t *testing.T) {
				var reference *qualClaudeG2Observation
				for _, mode := range qualClaudeG2Modes {
					h := qualClaudeG2NewHarness(t, locus, mode)
					previous := h.hookState()
					if tc.busy {
						require.True(t, h.status.TrySetBusy("G2 concurrent owner"))
					}
					header := tc.header(locus)
					got := h.run(tc.fail, header, tc.body)

					// Upstream oracle.
					if tc.want == nil {
						require.NoError(t, got.rawErr, mode)
						require.False(t, got.ResultNil, mode)
					} else {
						require.ErrorIs(t, got.rawErr, tc.want, mode)
						require.True(t, got.ResultNil, mode)
						// Exact upstream error value: the bare error, except meta's
						// journal wrap (upstream meta 381).
						want := tc.want.Error()
						if locus == "meta" && tc.fail == "journal" {
							want = fmt.Errorf("%w for user accounts", tc.want).Error()
						}
						require.Equal(t, want, got.Err, mode)
					}
					require.Equal(t, tc.trace, got.Trace, mode)
					if tc.install {
						require.Equal(t, header.GetNonce(), got.HookAfter.Nonce, mode)
						require.Equal(t, header.GetRound(), got.HookAfter.Round, mode)
					} else {
						require.Equal(t, previous, got.HookAfter, mode)
					}
					require.Equal(t, !tc.busy, got.IdleAfter, mode)

					// Header-time step evidence per construction.
					queried := tc.reached && tc.candidate(locus) && (mode == qualClaudeG2Before || mode == qualClaudeG2Enforced)
					if queried {
						// The predicate is bound to the candidate coordinate at begin
						// (hooks/evaluatedHeaderTime.go:102-103); install and validation
						// re-evaluate the same closure.
						require.NotEmpty(t, got.coordinates, mode)
						for _, coordinate := range got.coordinates {
							require.Equal(t, fmt.Sprintf("%d/%d", header.GetEpoch(), header.GetRound()), coordinate, mode)
						}
					} else {
						require.Empty(t, got.coordinates, mode)
					}
					if tc.execute {
						// Upstream installs the header before execution (shard 384-387, meta 405-408).
						require.True(t, got.installed, mode)
						switch mode {
						case qualClaudeG2NoTimeOwner:
							require.ErrorIs(t, got.duringErr, drwaTime.ErrUnavailableHeaderTime)
						case qualClaudeG2DRWAOff:
							require.ErrorIs(t, got.duringErr, drwaTime.ErrInactiveHeaderTime)
							require.NotErrorIs(t, got.duringErr, drwaTime.ErrHeaderTimeBeforeEnforcement)
						case qualClaudeG2Before:
							require.ErrorIs(t, got.duringErr, drwaTime.ErrHeaderTimeBeforeEnforcement)
						case qualClaudeG2Enforced:
							require.NoError(t, got.duringErr)
							require.True(t, got.duringCtx)
						}
					}
					// The evaluated header time never survives the call.
					if mode == qualClaudeG2NoTimeOwner {
						require.ErrorIs(t, got.afterErr, drwaTime.ErrUnavailableHeaderTime)
					} else {
						require.ErrorIs(t, got.afterErr, drwaTime.ErrInactiveHeaderTime, mode)
						require.NotErrorIs(t, got.afterErr, drwaTime.ErrHeaderTimeBeforeEnforcement, mode)
					}

					// Differential: native outcome identical in every construction.
					if reference == nil {
						reference = &got
						continue
					}
					require.Equal(t, reference.Err, got.Err, mode)
					require.Equal(t, reference.ResultNil, got.ResultNil, mode)
					require.Equal(t, reference.Trace, got.Trace, mode)
					require.Equal(t, reference.HookAfter, got.HookAfter, mode)
					require.Equal(t, reference.IdleAfter, got.IdleAfter, mode)
				}
			})
		}
	}
}

// One processor and hook across every error path then two successes: a
// gate or lease left behind by any path would turn the later ordinary
// blocks into ErrInactiveHeaderTime (hooks/evaluatedHeaderTime.go:135-146).
func TestQualClaudeG2HeaderTimeReleasedAfterEveryOrdinaryPath(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		for _, mode := range qualClaudeG2Modes {
			t.Run(locus+"/"+string(mode), func(t *testing.T) {
				h := qualClaudeG2NewHarness(t, locus, mode)
				for _, tc := range qualClaudeG2Cases() {
					if tc.busy {
						require.True(t, h.status.TrySetBusy("G2 concurrent owner"))
					}
					got := h.run(tc.fail, tc.header(locus), tc.body)
					if tc.want == nil {
						require.NoError(t, got.rawErr, tc.name)
					} else {
						require.ErrorIs(t, got.rawErr, tc.want, tc.name)
					}
					require.Equal(t, tc.trace, got.Trace, tc.name)
					if tc.busy {
						h.status.SetIdle()
					}
				}
				for i := 0; i < 2; i++ {
					got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
					require.NoError(t, got.rawErr)
					require.Equal(t, []string{"busy", "round", "epoch", "execute", "idle"}, got.Trace)
					if mode == qualClaudeG2Enforced {
						require.True(t, got.duringCtx)
					}
				}
			})
		}
	}
}

// The adapter's gate refusal (hooks/evaluatedHeaderTime.go:138-139) needs a
// second proposal on the same hook while the first is in flight. The
// production status handler refuses it first (statusHandler/processStatusHandler.go:38-50),
// with upstream's ErrBlockProcessorBusy (upstream shard 322-324, meta 353-355),
// and the deferred end runs before SetIdle (LIFO), so the gate is free when
// the processor is idle again.
func TestQualClaudeG2HeaderTimeConcurrentProposalKeepsUpstreamBusyRefusal(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		for _, mode := range qualClaudeG2Modes {
			t.Run(locus+"/"+string(mode), func(t *testing.T) {
				h := qualClaudeG2NewHarness(t, locus, mode)
				hold, in := make(chan struct{}), make(chan struct{})
				h.mut.Lock()
				h.executeHold, h.executeIn = hold, in
				h.mut.Unlock()
				done := make(chan error, 1)
				go func() {
					_, err := h.processor.ProcessBlockProposal(qualClaudeG2Header(locus, 0), []byte("G2-first"), &block.Body{})
					done <- err
				}()
				select {
				case <-in:
				case <-time.After(10 * time.Second):
					require.Fail(t, "first proposal did not reach execution")
				}
				h.mut.Lock()
				before := len(h.coordinates)
				h.mut.Unlock()
				_, err := h.processor.ProcessBlockProposal(qualClaudeG2Header(locus, 0), []byte("G2-second"), &block.Body{})
				require.Equal(t, process.ErrBlockProcessorBusy, err)
				h.mut.Lock()
				after := len(h.coordinates)
				h.executeHold, h.executeIn = nil, nil
				h.mut.Unlock()
				// The refused proposal never reaches the header-time step.
				require.Equal(t, before, after)
				if mode == qualClaudeG2Before || mode == qualClaudeG2Enforced {
					require.NotZero(t, before)
				} else {
					require.Zero(t, before)
				}
				close(hold)
				require.NoError(t, <-done)
				require.True(t, h.status.IsIdle())
				got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
				require.NoError(t, got.rawErr)
			})
		}
	}
}

// Candidate-only guards, documented with their preconditions forced from
// outside the processor. Neither precondition arises from an ordinary-only
// block: the gate is taken only by ProcessBlockProposal itself
// (process/block/evaluatedHeaderTime.go callers: shardblockProposal.go:334,
// metablockProposal.go:371), and a lease only by HeaderTimeContext.Lease,
// whose production callers are all under process/drwa. The test records the
// candidate behaviour when forced: an early ErrInactiveHeaderTime before the
// upstream notifiers, with idle restored and the hook header untouched.
func TestQualClaudeG2HeaderTimeForcedAdmissionRefusals(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		t.Run(locus+"/gate_held", func(t *testing.T) {
			h := qualClaudeG2NewHarness(t, locus, qualClaudeG2Enforced)
			previous := h.hookState()
			_, end, err := h.hook.BeginDRWAHeaderEvaluationForHeader(qualClaudeG2Header(locus, 0))
			require.NoError(t, err)
			got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
			require.ErrorIs(t, got.rawErr, drwaTime.ErrInactiveHeaderTime)
			require.Equal(t, []string{"busy", "idle"}, got.Trace)
			require.Equal(t, previous, got.HookAfter)
			require.True(t, got.IdleAfter)
			end()
			require.NoError(t, h.run("", qualClaudeG2Header(locus, 0), &block.Body{}).rawErr)
		})
		t.Run(locus+"/lease_held", func(t *testing.T) {
			h := qualClaudeG2NewHarness(t, locus, qualClaudeG2Enforced)
			var release func()
			var leaseErr error
			h.mut.Lock()
			// Take a lease from inside the first block and keep it after return.
			h.onExecute = func() {
				context, err := h.hook.EvaluatedHeaderTimeContext()
				if err != nil {
					leaseErr = err
					return
				}
				_, _, release, leaseErr = context.Lease()
			}
			h.mut.Unlock()
			require.NoError(t, h.run("", qualClaudeG2Header(locus, 0), &block.Body{}).rawErr)
			require.NoError(t, leaseErr)
			require.NotNil(t, release)
			h.mut.Lock()
			h.onExecute = nil
			h.mut.Unlock()
			previous := h.hookState()
			got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
			require.ErrorIs(t, got.rawErr, drwaTime.ErrInactiveHeaderTime)
			require.Equal(t, []string{"busy", "idle"}, got.Trace)
			require.Equal(t, previous, got.HookAfter)
			require.True(t, got.IdleAfter)
			release()
			require.NoError(t, h.run("", qualClaudeG2Header(locus, 0), &block.Body{}).rawErr)
		})
	}
}

// D-G2-01: during shutdown the closed hook permits the native ordinary
// proposal but cannot furnish a DRWA evaluated-header capability.
func TestQualClaudeG2DefectClosedHookRefusesOrdinaryEnforcedBlock(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		t.Run(locus, func(t *testing.T) {
			h := qualClaudeG2NewHarness(t, locus, qualClaudeG2Enforced)
			require.NoError(t, h.hook.Close())
			got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
			// Upstream outcome.
			require.NoError(t, got.rawErr)
			require.Equal(t, []string{"busy", "round", "epoch", "execute", "idle"}, got.Trace)
		})
	}
}

// Control for the reproducer: the same Close on the DRWA-off and
// before-activation constructions keeps the upstream outcome.
func TestQualClaudeG2ClosedHookKeepsUpstreamOutcomeWithoutEnforcement(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		for _, mode := range []qualClaudeG2Mode{qualClaudeG2NoTimeOwner, qualClaudeG2DRWAOff, qualClaudeG2Before} {
			t.Run(locus+"/"+string(mode), func(t *testing.T) {
				h := qualClaudeG2NewHarness(t, locus, mode)
				require.NoError(t, h.hook.Close())
				got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
				require.NoError(t, got.rawErr)
				require.Equal(t, []string{"busy", "round", "epoch", "execute", "idle"}, got.Trace)
			})
		}
	}
}

// Real proposal-entry regression: the ordinary route reaches transaction
// processing, but a typed consumer cannot obtain a coordinate during shutdown.
// A capability acquired before shutdown also cannot enter its effect callback.
func TestQualRev17ClosedHookRefusesTypedConsumer(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		for _, closeBefore := range []bool{true, false} {
			name := "close_during_execution"
			if closeBefore {
				name = "already_closed"
			}
			t.Run(locus+"/"+name, func(t *testing.T) {
				h := qualClaudeG2NewHarness(t, locus, qualClaudeG2Enforced)
				if closeBefore {
					require.NoError(t, h.hook.Close())
				}
				effects := 0
				h.typedExecute = func() error {
					context, err := h.hook.EvaluatedHeaderTimeContext()
					if closeBefore {
						require.Nil(t, context)
						require.Equal(t, drwaTime.ErrInactiveHeaderTime, err)
						return err
					}
					require.NoError(t, err)
					require.NotNil(t, context)
					require.NoError(t, h.hook.Close())
					_, err = drwaTime.WithHeaderTime(h.hook, context, func() (*vmcommon.VMOutput, error) {
						effects++
						return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
					})
					require.Equal(t, drwaTime.ErrInactiveHeaderTime, err)
					_, errLease := context.Milliseconds()
					require.Equal(t, drwaTime.ErrInactiveHeaderTime, errLease)
					return err
				}
				got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
				require.Equal(t, drwaTime.ErrInactiveHeaderTime, got.rawErr)
				require.True(t, got.ResultNil)
				require.Equal(t, []string{"busy", "round", "epoch", "execute", "idle"}, got.Trace)
				require.True(t, got.installed)
				require.True(t, got.IdleAfter)
				require.Equal(t, drwaTime.ErrInactiveHeaderTime, got.afterErr)
				require.Zero(t, effects)
			})
		}
	}
}

// A retained typed lease is not an ordinary proposal dependency once the
// owner is closed. It must remain inactive until released by its caller.
func TestQualRev17ClosedHookOrdinaryWithRetainedLease(t *testing.T) {
	for _, locus := range []string{"shard", "meta"} {
		t.Run(locus, func(t *testing.T) {
			h := qualClaudeG2NewHarness(t, locus, qualClaudeG2Enforced)
			var context *drwaTime.HeaderTimeContext
			var release func()
			h.onExecute = func() {
				var err error
				context, err = h.hook.EvaluatedHeaderTimeContext()
				require.NoError(t, err)
				_, _, release, err = context.Lease()
				require.NoError(t, err)
				require.NotNil(t, release)
			}
			require.NoError(t, h.run("", qualClaudeG2Header(locus, 0), &block.Body{}).rawErr)
			defer release()
			h.onExecute = nil
			require.NoError(t, h.hook.Close())
			got := h.run("", qualClaudeG2Header(locus, 0), &block.Body{})
			require.NoError(t, got.rawErr)
			require.Equal(t, []string{"busy", "round", "epoch", "execute", "idle"}, got.Trace)
			require.Equal(t, drwaTime.ErrInactiveHeaderTime, got.duringErr)
			require.False(t, got.duringCtx)
			require.True(t, got.installed)
			_, err := context.Milliseconds()
			require.Equal(t, drwaTime.ErrInactiveHeaderTime, err)
		})
	}
}
