package drwa

import (
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-24 24.3/24.4 (Claude helper lane). The real native block-chain hook of
// the T42 fixture (qualT42Hook), built here with two additional inputs that
// the T42 fixture leaves at their mocks:
//
//   - otherTime: every other time the hook can see besides the header in
//     evaluation is set to it: the round handler's wall-clock time stamp and
//     round time, the current and last executed block headers of the chain
//     handler and the epoch-start header. A
//     consumer that read any of them, or the process wall clock, instead of
//     the evaluated header would decide differently.
//   - enabledAt: the per-header native activation predicate the production
//     factory passes as DRWAHeaderTimeEnabledAt (blockProcessorCreator.go
//     drwaHeaderTimeEnabledAt). Its numbers here are a synthetic fixture
//     coordinate, not an admitted enforcement epoch or round; the real
//     configuration candidate is bound to the hook at the same kind of
//     coordinate in factory/processing TestQualSP224InstalledActivationBounds.
//
// Proof, authority and funding hosts stay the synthetic fixtures of each
// consumer's own tests. Nothing here is a lawful supplier or an admission.
type qualClaudeSP224HookInputs struct {
	otherTime uint64
	enabledAt func(epoch uint32, round uint64) bool
}

func qualClaudeSP224Hook(t *testing.T, accounts state.AccountsAdapter, shard uint32, in qualClaudeSP224HookInputs) *hooks.BlockChainHookImpl {
	t.Helper()
	pool := dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		if flag == common.SupernovaFlag {
			return epoch >= 10
		}
		return true
	}
	flags.GetCurrentEpochCalled = func() uint32 { return 77 }
	coordinator := testscommon.NewMultiShardsCoordinatorMock(3)
	coordinator.CurrentShard = shard
	epochStart := uint64(100)
	rounds := &testscommon.RoundHandlerMock{}
	chain := &testscommon.ChainHandlerStub{}
	if in.otherTime != 0 {
		epochStart = in.otherTime
		other := in.otherTime
		rounds.TimeStampCalled = func() time.Time { return time.UnixMilli(int64(other)) }
		rounds.GetTimeStampForRoundCalled = func(uint64) uint64 { return other }
		rounds.TimeDurationForRoundCalled = func(uint64) time.Duration { return time.Duration(other) * time.Millisecond }
		chain.GetCurrentBlockHeaderCalled = func() data.HeaderHandler { return qualT42Header(shard, other) }
		chain.GetLastExecutedBlockHeaderCalled = func() data.HeaderHandler { return qualT42Header(shard, other) }
	}
	args := hooks.ArgBlockChainHook{
		Accounts: accounts, PubkeyConv: testscommon.NewPubkeyConverterMock(32),
		StorageService: &storageMock.ChainStorerStub{}, BlockChain: chain,
		ShardCoordinator: coordinator, Marshalizer: &marshal.GogoProtoMarshalizer{},
		Uint64Converter:   &mock.Uint64ByteSliceConverterMock{},
		BuiltInFunctions:  builtInFunctions.NewBuiltInFunctionContainer(),
		NFTStorageHandler: &testscommon.SimpleNFTStorageHandlerStub{}, GlobalSettingsHandler: &testscommon.ESDTGlobalSettingsHandlerStub{},
		DataPool: pool, CompiledSCPool: pool.SmartContracts(), EpochNotifier: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandler: flags, NilCompiledSCStore: true,
		GasSchedule: testscommon.NewGasScheduleNotifierMock(make(map[string]map[string]uint64)),
		Counter:     &testscommon.BlockChainHookCounterStub{}, MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger: &testscommon.EpochStartTriggerStub{}, RoundHandler: rounds,
		Hasher: blake2b.NewBlake2b(), DRWAHeaderTimeEnabled: func() bool { return true },
		DRWAHeaderTimeEnabledAt: in.enabledAt,
	}
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	qualClaudeSP224RoundsOf.Store(hook, rounds)
	t.Cleanup(func() { qualClaudeSP224RoundsOf.Delete(hook); require.NoError(t, hook.Close()) })
	require.NoError(t, hook.SetEpochStartHeader(qualT42Header(shard, epochStart)))
	return hook
}

// qualClaudeSP224RoundsOf keeps the round handler each hook of
// qualClaudeSP224Hook was built with, so a test can assert the conflicting
// round-handler times it configured.
var qualClaudeSP224RoundsOf sync.Map // *hooks.BlockChainHookImpl -> *testscommon.RoundHandlerMock

func qualClaudeSP224Rounds(t *testing.T, hook *hooks.BlockChainHookImpl) *testscommon.RoundHandlerMock {
	t.Helper()
	rounds, ok := qualClaudeSP224RoundsOf.Load(hook)
	require.True(t, ok, "the hook was built by qualClaudeSP224Hook")
	return rounds.(*testscommon.RoundHandlerMock)
}

// qualClaudeSP224Header is the T42 fixture header at a chosen epoch and round.
func qualClaudeSP224Header(shard uint32, epoch uint32, round, milliseconds uint64) data.HeaderHandler {
	if shard == core.MetachainShardId {
		return &block.MetaBlockV3{Epoch: epoch, Round: round, Nonce: 20, TimestampMs: milliseconds, ChainID: []byte("T42-fixture")}
	}
	return &block.HeaderV3{Epoch: epoch, ShardID: shard, Round: round, Nonce: 20, TimestampMs: milliseconds, ChainID: []byte("T42-fixture")}
}

// qualClaudeSP224Evaluate installs a header as the block processors do
// (BeginDRWAHeaderEvaluationForHeader with the candidate, then its
// installer) and returns the hook's typed answer for it.
func qualClaudeSP224Evaluate(t *testing.T, hook *hooks.BlockChainHookImpl, header data.HeaderHandler) (*HeaderTimeContext, func(), error) {
	t.Helper()
	install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
	require.NoError(t, err)
	t.Cleanup(end)
	require.NoError(t, install(header))
	context, err := hook.EvaluatedHeaderTimeContext()
	return context, end, err
}

// qualClaudeSP224Outcome runs one consumer operation under a context and
// returns its error. A refusal must leave the store's root and journal as
// they were; so must an accepted read-only observation (readOnly).
func qualClaudeSP224Outcome(t *testing.T, c *qualSP224Consumer, context *HeaderTimeContext, readOnly bool) error {
	t.Helper()
	root, journal := qualSP224State(t, c.store)
	err := c.run(context)
	if err != nil || readOnly {
		after, afterJournal := qualSP224State(t, c.store)
		require.Equal(t, root, after, "a refused operation or an accepted observation changes no state")
		require.Equal(t, journal, afterJournal, "a refused operation or an accepted observation leaves no journal entry")
	}
	return err
}
