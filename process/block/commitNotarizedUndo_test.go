package block_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/configs"
	"github.com/multiversx/mx-chain-go/common/graceperiod"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/track"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
)

func realTrackerBaseArguments(shardCoordinator sharding.Coordinator) track.ArgBaseTracker {
	headerValidator, _ := blproc.NewHeaderValidator(blproc.ArgsHeaderValidator{
		Hasher:              &hashingMocks.HasherMock{},
		Marshalizer:         &mock.MarshalizerMock{},
		EnableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{},
	})
	epochChangeGracePeriod, _ := graceperiod.NewEpochChangeGracePeriod([]config.EpochChangeGracePeriodByEpoch{{EnableEpoch: 0, GracePeriodInRounds: 1}})
	processConfigs, _ := configs.NewProcessConfigsHandler([]config.ProcessConfigByEpoch{{
		EnableEpoch:                       0,
		MaxMetaNoncesBehind:               15,
		MaxMetaNoncesBehindForGlobalStuck: 30,
		MaxShardNoncesBehind:              15,
	}}, []config.ProcessConfigByRound{{
		EnableRound:                            0,
		MaxRoundsWithoutNewBlockReceived:       10,
		MaxRoundsToKeepUnprocessedTransactions: 50,
		MaxRoundsToKeepUnprocessedMiniBlocks:   50,
		NumFloodingRoundsSlowReacting:          20,
		NumFloodingRoundsFastReacting:          30,
		NumFloodingRoundsOutOfSpecs:            40,
		MaxConsecutiveRoundsOfRatingDecrease:   600,
		MaxBlockProcessingTimeMs:               1000,
		RoundModulusTriggerWhenSyncIsStuck:     20,
		ExtraDelayForRequestBlockInfoMs:        1,
	}}, &epochNotifier.RoundNotifierStub{})

	return track.ArgBaseTracker{
		Hasher:           &hashingMocks.HasherMock{},
		HeaderValidator:  headerValidator,
		Marshalizer:      &mock.MarshalizerMock{},
		RequestHandler:   &testscommon.RequestHandlerStub{},
		RoundHandler:     &mock.RoundHandlerMock{},
		ShardCoordinator: shardCoordinator,
		Store:            initStore(),
		StartHeaders:     createGenesisBlocks(shardCoordinator),
		PoolsHolder:      dataRetrieverMock.NewPoolsHolderMock(),
		WhitelistHandler: &testscommon.WhiteListHandlerStub{},
		FeeHandler: &economicsmocks.EconomicsHandlerMock{
			MaxGasLimitPerBlockForSafeCrossShardCalled:     func() uint64 { return 1500000000 },
			MaxGasLimitPerMiniBlockForSafeCrossShardCalled: func() uint64 { return 250000000 },
		},
		EnableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{
			IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
				return false
			},
		},
		EnableRoundsHandler:           &testscommon.EnableRoundsHandlerStub{},
		EpochChangeGracePeriodHandler: epochChangeGracePeriod,
		ProcessConfigsHandler:         processConfigs,
		ProofsPool:                    &dataRetrieverMock.ProofsPoolMock{},
	}
}

type notarizedState struct {
	cross map[uint32][]uint64
	self  map[uint32][]uint64
}

func notarizedNonces(tracker process.BlockTracker, shardIDs []uint32) notarizedState {
	state := notarizedState{cross: make(map[uint32][]uint64), self: make(map[uint32][]uint64)}
	for _, shardID := range shardIDs {
		for offset := uint64(0); offset < 10; offset++ {
			header, _, err := tracker.GetCrossNotarizedHeader(shardID, offset)
			if err != nil {
				break
			}
			state.cross[shardID] = append(state.cross[shardID], header.GetNonce())
		}
		for offset := uint64(0); offset < 10; offset++ {
			header, _, err := tracker.GetSelfNotarizedHeader(shardID, offset)
			if err != nil {
				break
			}
			state.self[shardID] = append(state.self[shardID], header.GetNonce())
		}
	}

	return state
}

// failingSelectedMetaContext is a DRWA selected-meta owner whose completion refuses the commit
type failingSelectedMetaContext struct{}

func (*failingSelectedMetaContext) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (*failingSelectedMetaContext) EndBlock(bool)                               {}
func (o *failingSelectedMetaContext) IsInterfaceNil() bool                      { return o == nil }
func (*failingSelectedMetaContext) SelectedMetaContextActive(data.ShardHeaderHandler) bool {
	return true
}
func (*failingSelectedMetaContext) CaptureValidatedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error {
	return nil
}
func (*failingSelectedMetaContext) PrepareSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64, []byte, uint64) error {
	return nil
}
func (*failingSelectedMetaContext) CompleteSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error {
	return errSelectedMetaRefused
}

var errSelectedMetaRefused = errors.New("selected meta context refused")

// A shard commit whose DRWA selected-meta completion fails after the cross notarized header was
// added must remove only that header: the self notarized headers of the previous commits stay.
func TestShardProcessor_CommitBlockSelectedMetaFailureRemovesOnlyTheCrossNotarizedHeader(t *testing.T) {
	t.Parallel()

	c := createV3CommitFailureChain(t, 0)
	failedHeader := c.headers[2]

	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
	coreComponents.Hash = sha256.NewSha256()
	dataComponents.BlockChain = c.blockChain
	dataComponents.Storage = commitFailureStore(t)
	dataComponents.DataPool = commitFailureDataPool(c)
	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.ExecutionManager = c.execManager
	arguments.ExecutionResultsVerifier = c.verifier
	arguments.ForkDetector = &mock.ForkDetectorMock{}
	arguments.DRWAFinalityImport = &failingSelectedMetaContext{}

	shardCoordinator := bootstrapComponents.ShardCoordinator()
	trackerArguments := realTrackerBaseArguments(shardCoordinator)
	// the tracker hashes the genesis headers as the processor does
	trackerArguments.Hasher = coreComponents.Hash
	trackerArguments.Marshalizer = coreComponents.IntMarsh
	tracker, err := track.NewShardBlockTrack(track.ArgShardTracker{ArgBaseTracker: trackerArguments})
	require.NoError(t, err)
	// the commits of n-2 and n-1 notarized them by the shard itself
	tracker.AddSelfNotarizedHeader(0, c.headers[0], c.hashes[0])
	tracker.AddSelfNotarizedHeader(0, c.headers[1], c.hashes[1])
	arguments.BlockTracker = tracker

	shardIDs := []uint32{0, core.MetachainShardId}
	before := notarizedNonces(tracker, shardIDs)
	require.Equal(t, []uint64{384, 383, 0}, before.self[0])

	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)

	err = sp.CommitBlock(failedHeader, &block.Body{})
	require.ErrorIs(t, err, errSelectedMetaRefused)
	require.Equal(t, before, notarizedNonces(tracker, shardIDs), "the failed commit leaves the notarized headers as they were")
}

// A metachain V3 commit whose pending miniblocks update fails after the cross notarized headers were
// added must remove them, or its retry checks the shard headers against headers it never committed.
func TestMetaProcessor_CommitBlockV3PendingMiniBlocksFailureRemovesTheCrossNotarizedHeaders(t *testing.T) {
	t.Parallel()

	c := createV3CommitFailureChain(t, core.MetachainShardId)
	failedHeader := c.headers[2]
	errAddProcessed := errors.New("add processed header failed")

	coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
	coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
	coreComponents.Hash = sha256.NewSha256()
	dataComponents.BlockChain = c.blockChain
	dataComponents.Storage = commitFailureStore(t)
	dataComponents.DataPool = commitFailureDataPool(c)
	arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.ExecutionManager = c.execManager
	arguments.ExecutionResultsVerifier = c.verifier
	arguments.ForkDetector = &mock.ForkDetectorMock{}
	arguments.PendingMiniBlocksHandler = &mock.PendingMiniBlocksHandlerStub{
		AddProcessedHeaderCalled: func(handler data.HeaderHandler) error {
			return errAddProcessed
		},
	}

	shardCoordinator := mock.NewMultiShardsCoordinatorMock(1)
	shardCoordinator.CurrentShard = core.MetachainShardId
	tracker, err := track.NewMetaBlockTrack(track.ArgMetaTracker{ArgBaseTracker: realTrackerBaseArguments(shardCoordinator)})
	require.NoError(t, err)
	// the commits of n-2 and n-1 notarized them by the metachain itself
	tracker.AddSelfNotarizedHeader(core.MetachainShardId, c.headers[0], c.hashes[0])
	tracker.AddSelfNotarizedHeader(core.MetachainShardId, c.headers[1], c.hashes[1])
	arguments.BlockTracker = tracker

	shardIDs := []uint32{0, core.MetachainShardId}
	before := notarizedNonces(tracker, shardIDs)

	mp, err := blproc.NewMetaProcessor(arguments)
	require.NoError(t, err)

	err = mp.CommitBlock(failedHeader, &block.Body{})
	require.ErrorIs(t, err, errAddProcessed)
	require.Equal(t, before, notarizedNonces(tracker, shardIDs), "the failed commit leaves the notarized headers as they were")
}
