package drwa

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks/counters"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Lane E's lead (read, not established): the node applies its joint
// epoch-and-round enforcement predicate to the header-time capability
// (factory/processing/blockProcessorCreator.go drwaHeaderTimeEnabledAt:
// enabledAt = CheckEnforcedBlock(epoch, round) == nil), and the hook installs
// no header time for a block the predicate rejects
// (process/smartContract/hooks/evaluatedHeaderTime.go
// beginDRWAHeaderEvaluation). registrationCandidate.WithDRWANativeCall reads
// that context before the ingress runs and returns ExecutionFailed with
// vm.ErrDRWAExecution when it is missing. This file measures what a
// destination miniblock does with an accepted-form registration in such a
// block, followed by an ordinary transaction; it changes no product code.

// lanetHeaderOnlyHookAt is qualNativeCreateVMAndBlockchainHookAndDataPool's
// header-only hook (nativeHeaderOnly true), with the node's epoch-and-round
// predicate set as the factory sets it (ArgBlockChainHook.DRWAHeaderTimeEnabledAt).
func lanetHeaderOnlyHookAt(accnts state.AccountsAdapter, shardCoordinator sharding.Coordinator, epochNotifierInstance process.EpochNotifier,
	enableEpochsHandler common.EnableEpochsHandler, guardedAccountHandler vmcommon.GuardedAccountHandler, enabledAt func(uint32, uint64) bool,
) (*hooks.BlockChainHookImpl, *dataRetrieverMock.PoolsHolderMock) {
	gasSchedule := qualNativeCreateMockGasScheduleNotifier()
	dnsV2Decoded, _ := qualNativeAddressConverter.Decode(qualNativeDNSV2Address)
	argsBuiltIn := builtInFunctions.ArgsCreateBuiltInFunctionContainer{
		GasSchedule:               gasSchedule,
		MapDNSAddresses:           map[string]struct{}{string(qualNativeDNSAddress): {}},
		MapDNSV2Addresses:         map[string]struct{}{string(dnsV2Decoded): {}, string(qualNativeDNSAddress): {}},
		Marshalizer:               integrationtests.TestMarshalizer,
		Accounts:                  accnts,
		ShardCoordinator:          shardCoordinator,
		EpochNotifier:             epochNotifierInstance,
		EnableEpochsHandler:       enableEpochsHandler,
		MaxNumNodesInTransferRole: 100,
		GuardedAccountHandler:     guardedAccountHandler,
	}
	argsBuiltIn.AutomaticCrawlerAddresses = qualNativeCrawlerAddresses(argsBuiltIn.ShardCoordinator)
	builtInFuncFactory, _ := builtInFunctions.CreateBuiltInFunctionsFactory(argsBuiltIn)
	esdtTransferParser, _ := parsers.NewESDTTransferParser(integrationtests.TestMarshalizer)
	counter, _ := counters.NewUsageCounter(esdtTransferParser, enableEpochsHandler)
	datapool := dataRetrieverMock.NewPoolsHolderMock()
	args := hooks.ArgBlockChainHook{
		Accounts:                 accnts,
		PubkeyConv:               qualNativeHexConverter,
		StorageService:           &storageStubs.ChainStorerStub{},
		BlockChain:               &testscommon.ChainHandlerStub{},
		ShardCoordinator:         shardCoordinator,
		Marshalizer:              integrationtests.TestMarshalizer,
		Uint64Converter:          &mock.Uint64ByteSliceConverterMock{},
		BuiltInFunctions:         builtInFuncFactory.BuiltInFunctionContainer(),
		NFTStorageHandler:        builtInFuncFactory.NFTStorageHandler(),
		GlobalSettingsHandler:    builtInFuncFactory.ESDTGlobalSettingsHandler(),
		DataPool:                 datapool,
		CompiledSCPool:           datapool.SmartContracts(),
		NilCompiledSCStore:       true,
		ConfigSCStorage:          *qualNativeDefaultStorageConfig(),
		EpochNotifier:            epochNotifierInstance,
		EnableEpochsHandler:      enableEpochsHandler,
		GasSchedule:              gasSchedule,
		Counter:                  counter,
		MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger:        &testscommon.EpochStartTriggerStub{},
		RoundHandler:             &testscommon.RoundHandlerMock{},
		Hasher:                   integrationtests.TestHasher,
		DRWAHeaderTimeEnabled:    func() bool { return true },
		DRWAHeaderTimeEnabledAt:  enabledAt,
	}
	hook, err := hooks.NewBlockChainHookImpl(args)
	if err != nil {
		panic(err)
	}
	return hook, datapool
}

// lanetPredicateResult is one measured block.
type lanetPredicateResult struct {
	Case               string              `json:"case"`
	BlockEpoch         uint32              `json:"block_epoch"`
	BlockRound         uint64              `json:"block_round"`
	PredicateAtBlock   bool                `json:"predicate_at_block"`
	IngressEnableEpoch uint32              `json:"ingress_enable_epoch"`
	HeaderContextError string              `json:"header_context_error_in_block"`
	Attempts           []*lanetBlockResult `json:"attempts"`
	ErrIsInactive      bool                `json:"error_is_inactive_header_time"`
}

const (
	lanetEnforcementEpoch = uint32(2) // the world's setup header epoch (SupernovaEnableEpoch of the fixture)
	lanetEnforcementRound = uint64(500)
)

func lanetEnforcedAt(epoch uint32, round uint64) bool {
	return epoch >= lanetEnforcementEpoch && round >= lanetEnforcementRound
}

// lanetPredicateBlock builds the miniblock (accepted registration, ordinary
// transferOwnership), ends the world's setup evaluation and begins the
// block's evaluation through BeginDRWAHeaderEvaluationForHeader, as the block
// processor does (process/block/evaluatedHeaderTime.go), then processes the
// miniblock twice with an accounts revert between the attempts.
func lanetPredicateBlock(t *testing.T, label string, epoch uint32, round uint64, ingressEnableEpoch uint32) *lanetPredicateResult {
	t.Helper()
	b := lanetBlockBuildWith(t, func(b *lanetBlock) {
		w := b.bw.w
		b.entries = append(b.entries, lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash})
	}, lanetEnforcedAt)
	w := b.bw.w
	w.candidate.ingress.args.EnableEpoch = ingressEnableEpoch
	w.end()
	header := &block.MetaBlockV3{Epoch: epoch, Round: round, TimestampMs: w.header.GetTimeStamp(), ChainID: w.header.GetChainID()}
	impl, isImpl := w.hook.(*hooks.BlockChainHookImpl)
	require.True(t, isImpl, "the world's hook is the node's blockchain hook")
	install, end, err := impl.BeginDRWAHeaderEvaluationForHeader(header)
	require.NoError(t, err)
	t.Cleanup(end)
	require.NoError(t, install(header))
	res := &lanetPredicateResult{Case: label, BlockEpoch: epoch, BlockRound: round, PredicateAtBlock: lanetEnforcedAt(epoch, round), IngressEnableEpoch: ingressEnableEpoch}
	if _, ctxErr := w.hook.EvaluatedHeaderTimeContext(); ctxErr != nil {
		res.HeaderContextError = ctxErr.Error()
	}
	snapshot := w.store.JournalLen()
	first := b.run(t, 1)
	require.NoError(t, w.store.RevertToSnapshot(snapshot))
	second := b.run(t, 2)
	res.Attempts = []*lanetBlockResult{first, second}
	res.ErrIsInactive = first.Err != "" && first.IsDRWA && errorsIsInactive(first.Err)
	out, _ := json.MarshalIndent(res, "", " ")
	t.Logf("LANET_PREDICATE %s", out)
	return res
}

func errorsIsInactive(message string) bool {
	return message != "" && strings.Contains(message, ErrInactiveHeaderTime.Error())
}

// TestQualLanetHeaderTimePredicateFalseBlock measures the lead: a block whose
// coordinates the node's enforcement predicate rejects, by epoch and by round.
// The pins state what the processor does on this head.
func TestQualLanetHeaderTimePredicateFalseBlock(t *testing.T) {
	t.Run("control: enforced block", func(t *testing.T) {
		r := lanetPredicateBlock(t, "control", lanetEnforcementEpoch, lanetEnforcementRound, lanetEnforcementEpoch)
		require.True(t, r.PredicateAtBlock)
		require.Empty(t, r.HeaderContextError)
		for _, a := range r.Attempts {
			require.Empty(t, a.Err, "attempt %d", a.Attempt)
			require.Equal(t, 1, a.Index, "attempt %d", a.Attempt)
			require.Equal(t, "CONSUMED", a.IntentStatus, "attempt %d", a.Attempt)
			require.Equal(t, "successor (transferOwnership executed)", a.AAAOwner, "attempt %d", a.Attempt)
		}
	})
	for _, c := range []struct {
		label  string
		epoch  uint32
		round  uint64
		ingres uint32
	}{
		{"before the enforcement epoch (ingress enable epoch as the node's)", lanetEnforcementEpoch - 1, lanetEnforcementRound, lanetEnforcementEpoch},
		{"before the enforcement epoch (ingress enable epoch 0)", lanetEnforcementEpoch - 1, lanetEnforcementRound, 0},
		{"before the enforcement round", lanetEnforcementEpoch, lanetEnforcementRound - 1, lanetEnforcementEpoch},
	} {
		c := c
		t.Run(c.label, func(t *testing.T) {
			r := lanetPredicateBlock(t, c.label, c.epoch, c.round, c.ingres)
			require.False(t, r.PredicateAtBlock)
			require.Equal(t, ErrHeaderTimeBeforeEnforcement.Error(), r.HeaderContextError,
				"no header time is installed for the block, and the source says why")
			for _, a := range r.Attempts {
				// Measured at b14a6f7de2: the accepted-form registration ended
				// in the fatal class and the miniblock failed at every attempt
				// (DEFECTS item 28). Corrected under owner decision 77 rule A:
				// the registration is a denial, the miniblock is processed,
				// the intent stays OPEN and the ordinary transaction executes.
				require.Empty(t, a.Err, "attempt %d", a.Attempt)
				require.False(t, a.IsDRWA, "attempt %d", a.Attempt)
				require.Equal(t, 1, a.Index, "attempt %d", a.Attempt)
				require.Equal(t, "OPEN", a.IntentStatus, "attempt %d", a.Attempt)
				require.Equal(t, "successor (transferOwnership executed)", a.AAAOwner, "attempt %d", a.Attempt)
			}
		})
	}
	t.Run("the ended evaluation's error, for comparison", func(t *testing.T) {
		b := lanetBlockBuildWith(t, func(b *lanetBlock) {}, lanetEnforcedAt)
		w := b.bw.w
		w.end()
		_, err := w.hook.EvaluatedHeaderTimeContext()
		require.Error(t, err)
		t.Logf("LANET_PREDICATE_ENDED %q is-inactive=%v", err.Error(), errors.Is(err, ErrInactiveHeaderTime))
		require.True(t, errors.Is(err, ErrInactiveHeaderTime))
		require.False(t, errors.Is(err, ErrHeaderTimeBeforeEnforcement), "an ended evaluation is not a block before enforcement")
	})
	_ = vm.ErrDRWAExecution
	_ = core.MetachainShardId
}
