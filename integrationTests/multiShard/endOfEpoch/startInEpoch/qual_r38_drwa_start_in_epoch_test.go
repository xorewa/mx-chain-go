package startInEpoch

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	bootstrapFactory "github.com/multiversx/mx-chain-go/factory/bootstrap"
	processingFactory "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart/bootstrap"
	"github.com/multiversx/mx-chain-go/epochStart/bootstrap/types"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/integrationTests/multiShard/endOfEpoch"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/drwa"
	interceptorsFactory "github.com/multiversx/mx-chain-go/process/interceptors/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/directoryhandler"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/latestData"
	"github.com/multiversx/mx-chain-go/storage/pathmanager"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	componentsStub "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/multiversx/mx-chain-go/testscommon/scheduledDataSyncer"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
)

// qualR38StartInEpoch follows the unchanged upstream startInEpoch test harness
// through its real Bootstrap and native storage reader. The test network uses
// the upstream synthetic consensus fixtures; no external network is accessed.
func qualR38StartInEpoch(t *testing.T, shardID, epoch uint32, inspectReload, active, managed bool) {
	t.Helper()
	qualR38StartInEpochWithProfile(t, shardID, epoch, inspectReload, active, managed, false)
}

func qualR38StartInEpochWithProfile(t *testing.T, shardID, epoch uint32, inspectReload, active, managed, supernova bool) {
	t.Helper()
	numOfShards := 2
	numNodesPerShard := 3
	numMetachainNodes := 3

	enableEpochsConfig := config.EnableEpochs{
		StakingV2EnableEpoch:                 integrationTests.UnreachableEpoch,
		ScheduledMiniBlocksEnableEpoch:       integrationTests.UnreachableEpoch,
		MiniBlockPartialExecutionEnableEpoch: integrationTests.UnreachableEpoch,
		RefactorPeersMiniBlocksEnableEpoch:   integrationTests.UnreachableEpoch,
		StakingV4Step1EnableEpoch:            integrationTests.UnreachableEpoch,
		StakingV4Step2EnableEpoch:            integrationTests.UnreachableEpoch,
		StakingV4Step3EnableEpoch:            integrationTests.UnreachableEpoch,
		AndromedaEnableEpoch:                 integrationTests.UnreachableEpoch,
		SupernovaEnableEpoch:                 integrationTests.UnreachableEpoch,
	}

	if active {
		enableEpochsConfig.RefactorPeersMiniBlocksEnableEpoch = 1
		enableEpochsConfig.AndromedaEnableEpoch = 1
	}

	const supernovaRound = 35
	roundsConfig := testscommon.GetDefaultRoundsConfig()
	if supernova {
		// The legacy rewards creator cannot execute V3 epoch proposals.
		enableEpochsConfig.StakingV2EnableEpoch = 2
		enableEpochsConfig.SupernovaEnableEpoch = 3
		roundsConfig = integrationTests.GetSupernovaRoundConfigActivatedAt(supernovaRound)
	}
	nodes := integrationTests.CreateNodesWithEnableEpochsAndEnableRounds(
		numOfShards, numNodesPerShard, numMetachainNodes, enableEpochsConfig, roundsConfig,
	)

	roundsPerEpoch := uint64(10)
	for _, node := range nodes {
		node.EpochStartTrigger.SetRoundsPerEpoch(roundsPerEpoch)
	}

	leaders := make([]*integrationTests.TestProcessorNode, numOfShards+1)
	for i := 0; i < numOfShards; i++ {
		leaders[i] = nodes[i*numNodesPerShard]
	}
	leaders[numOfShards] = nodes[numOfShards*numNodesPerShard]

	// The upstream helper only logs fixture keys and delays. Preserve the delay
	// without putting even ephemeral fixture private keys into the test log.
	time.Sleep(integrationTests.P2pBootstrapDelay)

	defer func() {
		for _, n := range nodes {
			n.Close()
		}
	}()

	initialVal := big.NewInt(1000000000)
	sendValue := big.NewInt(5)
	if !managed {
		integrationTests.MintAllNodes(nodes, initialVal)
	}
	receiverAddress := []byte("12345678901234567890123456789012")

	round := uint64(0)
	nonce := uint64(0)
	round = integrationTests.IncrementAndPrintRound(round)
	nonce++

	time.Sleep(time.Second)

	generalConfig := getGeneralConfig()
	if supernova {
		generalConfig.ProofsStorage.DB.Type = "LvlDBSerial"
	}
	roundDurationMillis := 4000
	numRoundsPerEpoch := nodes[0].Node.GetCoreComponents().ChainParametersHandler().CurrentChainParameters().RoundsPerEpoch
	epochDurationMillis := numRoundsPerEpoch * int64(roundDurationMillis)
	prefsConfig := config.PreferencesConfig{
		FullArchive:                false,
		DestinationShardAsObserver: strconv.FormatUint(uint64(shardID), 10),
	}

	pksBytes := integrationTests.CreatePkBytes(uint32(numOfShards))
	address := []byte("afafafafafafafafafafafafafafafaf")

	nodesConfig := &genesisMocks.NodesSetupStub{
		InitialNodesInfoCalled: func() (m map[uint32][]nodesCoordinator.GenesisNodeInfoHandler, m2 map[uint32][]nodesCoordinator.GenesisNodeInfoHandler) {
			oneMap := make(map[uint32][]nodesCoordinator.GenesisNodeInfoHandler)
			for i := uint32(0); i < uint32(numOfShards); i++ {
				oneMap[i] = append(oneMap[i], mock.NewNodeInfo(address, pksBytes[i], i, integrationTests.InitialRating))
			}
			oneMap[core.MetachainShardId] = append(oneMap[core.MetachainShardId],
				mock.NewNodeInfo(address, pksBytes[core.MetachainShardId], core.MetachainShardId, integrationTests.InitialRating))
			return oneMap, nil
		},
		GetStartTimeCalled: func() int64 {
			return time.Now().Add(-time.Duration(epochDurationMillis) * time.Millisecond).Unix()
		},
		GetRoundDurationCalled: func() uint64 {
			return 4000
		},
		GetChainIdCalled: func() string {
			return string(integrationTests.ChainID)
		},
		GetShardConsensusGroupSizeCalled: func() uint32 {
			return 1
		},
		GetMetaConsensusGroupSizeCalled: func() uint32 {
			return 1
		},
		NumberOfShardsCalled: func() uint32 {
			return uint32(numOfShards)
		},
		GetMinTransactionVersionCalled: func() uint32 {
			return integrationTests.MinTransactionVersion
		},
	}
	// A native coordinator subscribed before the first epoch is the source
	// of the comparison; it is not populated from bootstrap output.
	var onlineRegistry nodesCoordinator.NodesCoordinator
	newShuffler := func(handler common.EnableEpochsHandler) nodesCoordinator.NodesShuffler {
		if !inspectReload {
			return &shardingMocks.NodeShufflerMock{}
		}
		shuffler, err := nodesCoordinator.NewHashValidatorsShuffler(&nodesCoordinator.NodesShufflerArgs{
			ShuffleBetweenShards: false, EnableEpochsHandler: handler, EnableEpochs: enableEpochsConfig,
		})
		require.NoError(t, err)
		return shuffler
	}
	cp := &chainParameters.ChainParametersHandlerStub{
		ChainParametersForEpochCalled: func(uint32) (config.ChainParametersByEpochConfig, error) {
			return config.ChainParametersByEpochConfig{RoundsPerEpoch: int64(roundsPerEpoch), ShardConsensusGroupSize: 1, MetachainConsensusGroupSize: 1, ShardMinNumNodes: 1, MetachainMinNumNodes: 1}, nil
		},
		CurrentChainParametersCalled: func() config.ChainParametersByEpochConfig {
			return config.ChainParametersByEpochConfig{RoundsPerEpoch: int64(roundsPerEpoch), ShardConsensusGroupSize: 1, MetachainConsensusGroupSize: 1, ShardMinNumNodes: 1, MetachainMinNumNodes: 1}
		},
	}
	if inspectReload {
		online := leaders[numOfShards]
		rf, err := nodesCoordinator.NewNodesCoordinatorRegistryFactory(integrationTests.TestMarshalizer, 444)
		require.NoError(t, err)
		onlineRegistry, err = bootstrapFactory.CreateNodesCoordinator(
			&testscommon.ShuffleOutCloserStub{}, nodesConfig, config.PreferencesConfig{DestinationShardAsObserver: "0"},
			online.EpochStartNotifier, online.NodeKeys.MainKey.Pk, integrationTests.TestMarshalizer, integrationTests.TestHasher,
			&mock.RaterMock{}, genericMocks.NewStorerMock(), newShuffler(online.EnableEpochsHandler),
			core.MetachainShardId, &bootstrapMocks.BootstrapParamsHandlerMock{}, 0,
			make(chan endProcess.ArgEndProcess, 8), &nodeTypeProviderMock.NodeTypeProviderStub{},
			online.EnableEpochsHandler, online.DataPool.CurrentEpochValidatorInfo(), rf, cp)
		require.NoError(t, err)
	}
	// ----- wait for epoch end period
	committedShardHeaders := make(map[uint64]uint32)
	v3EpochStarts := make(map[uint32]data.MetaHeaderHandler)
	nrRoundsToPropagateMultiShard := uint64(5)
	if inspectReload || active {
		// At epoch three the native shard transition settles later in the
		// ten-round window. Keep the upstream final-meta-shard epoch assertion
		// intact and wait for its actual propagation before requesting bootstrap.
		nrRoundsToPropagateMultiShard = 8
	}
	if managed && inspectReload {
		// The epoch-nine metachain start is produced at round 99. Give both
		// source shards time to commit their epoch-nine starts before bootstrapping.
		nrRoundsToPropagateMultiShard = 14
	}
	lastSourceRound := (uint64(epoch) * roundsPerEpoch) + nrRoundsToPropagateMultiShard
	if supernova {
		// V3 epoch changes need an executed proposal before the epoch-start
		// metablock. Drive the source until the target reaches both shards.
		lastSourceRound += uint64(epoch) * 4
	}
	for i := uint64(0); i <= lastSourceRound; i++ {
		integrationTests.UpdateRound(nodes, round)
		if supernova && round >= supernovaRound {
			qualX16WaitSupernovaSourceEpoch(t, nodes, leaders[numOfShards])
			if round == supernovaRound {
				for _, node := range nodes {
					node.ExecutionManager.StartExecution()
				}
			}
			integrationTests.ProposeBlockWithProof(nodes, leaders, round, nonce)
			qualX16SyncSupernovaSource(t, nodes, leaders, nonce)
			meta, ok := leaders[numOfShards].BlockChain.GetCurrentBlockHeader().(data.MetaHeaderHandler)
			require.True(t, ok)
			if meta.IsStartOfEpochBlock() {
				require.True(t, meta.IsHeaderV3())
				v3EpochStarts[meta.GetEpoch()] = meta
			}
		} else if active {
			qualR38ProposeActiveRound(t, nodes, leaders, round, nonce, enableEpochsConfig.AndromedaEnableEpoch)
			qualR38SyncVersionedHeaders(t, nodes, leaders, nonce)
		} else {
			integrationTests.ProposeBlock(nodes, leaders, round, nonce)
			integrationTests.SyncBlock(t, nodes, leaders, round)
		}
		if inspectReload {
			header := nodes[1].BlockChain.GetCurrentBlockHeader()
			require.NotNil(t, header)
			require.Equal(t, nonce, header.GetNonce())
			committedShardHeaders[header.GetNonce()] = header.GetEpoch()
		}
		round = integrationTests.IncrementAndPrintRound(round)
		nonce++

		if !managed {
			for _, node := range nodes {
				integrationTests.CreateAndSendTransaction(node, nodes, sendValue, receiverAddress, "", integrationTests.AdditionalGasLimit)
			}
		}

		if supernova && v3EpochStarts[epoch] != nil && qualX16SupernovaSourceReady(leaders, epoch) {
			break
		}
		time.Sleep(integrationTests.StepDelay)
	}

	time.Sleep(time.Second)

	endOfEpoch.VerifyThatNodesHaveCorrectEpoch(t, epoch, nodes)
	if supernova {
		require.True(t, qualX16SupernovaSourceReady(leaders, epoch), "metachain must notarize both shards at the target epoch")
		for _, node := range nodes {
			if node.ShardCoordinator.SelfId() != core.MetachainShardId {
				continue
			}
			meta, ok := node.BlockChain.GetCurrentBlockHeader().(*block.MetaBlockV3)
			require.True(t, ok)
			for _, shardData := range meta.GetShardInfoHandlers() {
				header, err := process.GetShardHeader(shardData.GetHeaderHash(), node.DataPool.Headers(), integrationTests.TestMarshalizer, node.Storage)
				require.NoError(t, err)
				require.Equal(t, meta.GetEpoch(), header.GetEpoch())
			}
		}
		for current := epoch - 2; current <= epoch; current++ {
			meta := v3EpochStarts[current]
			require.NotNil(t, meta, "source meta epoch %d", current)
			miniBlocks, err := common.GetMiniBlockHeadersFromExecResult(meta)
			require.NoError(t, err)
			require.NotEmpty(t, miniBlocks)
			var peerBlocks int
			for _, header := range miniBlocks {
				if header.GetTypeInt32() == int32(block.PeerBlock) {
					peerBlocks++
				}
			}
			require.Positive(t, peerBlocks, "validator changes for epoch %d must be from V3 execution results", current)
			t.Logf("native source V3 metachain epoch %d start nonce %d carries %d execution-result peer miniblocks", current, meta.GetNonce(), peerBlocks)
		}
	} else {
		endOfEpoch.VerifyIfAddedShardHeadersAreWithNewEpoch(t, nodes)
	}

	epochHandler := &mock.EpochStartTriggerStub{
		MetaEpochCalled: func() uint32 {
			return epoch
		},
	}
	for _, node := range nodes {
		_ = dataRetriever.SetEpochHandlerToHdrResolver(node.ResolversContainer, epochHandler)
		_ = dataRetriever.SetEpochHandlerToHdrRequester(node.RequestersContainer, epochHandler)
	}

	defer func() {
		errRemoveDir := os.RemoveAll("Epoch_0")
		require.NoError(t, errRemoveDir)

		errRemoveDir = os.RemoveAll("Static")
		require.NoError(t, errRemoveDir)
	}()

	genesisShardCoordinator, _ := sharding.NewMultiShardCoordinator(nodesConfig.NumberOfShards(), 0)

	uint64Converter := uint64ByteSlice.NewBigEndianConverter()

	nodeToJoinLate := integrationTests.NewTestProcessorNode(integrationTests.ArgTestProcessorNode{
		MaxShards:            uint32(numOfShards),
		NodeShardId:          shardID,
		TxSignPrivKeyShardId: shardID,
		EpochsConfig:         &enableEpochsConfig,
		RoundsConfig:         &roundsConfig,
	})
	messenger := integrationTests.CreateMessengerWithNoDiscovery()
	time.Sleep(integrationTests.P2pBootstrapDelay)
	require.NoError(t, nodeToJoinLate.MainMessenger.Close())
	require.NoError(t, nodeToJoinLate.FullArchiveMessenger.Close())
	nodeToJoinLate.MainMessenger = messenger

	nodeToJoinLate.FullArchiveMessenger = &p2pmocks.MessengerStub{}
	defer nodeToJoinLate.Close()

	for _, n := range nodes {
		_ = n.ConnectOnMain(nodeToJoinLate)
	}

	roundHandler := &mock.RoundHandlerMock{}
	if setter, ok := any(roundHandler).(interface{ SetIndex(int64) }); ok {
		setter.SetIndex(int64(round))
	} else {
		// Pinned upstream 5123176d1f's fixture exposes this initial coordinate
		// as IndexField, before the later atomic test-harness change.
		index := reflect.ValueOf(roundHandler).Elem().FieldByName("IndexField")
		require.True(t, index.IsValid() && index.CanSet())
		index.SetInt(int64(round))
	}
	cryptoComponents := integrationTests.GetDefaultCryptoComponents()
	cryptoComponents.PubKey = nodeToJoinLate.NodeKeys.MainKey.Pk
	if managed {
		// Reuse a source validator identity with the late node's empty bootstrap DB.
		source := leaders[numOfShards]
		if shardID < uint32(numOfShards) {
			source = leaders[shardID]
		}
		cryptoComponents.PubKey = source.NodeKeys.MainKey.Pk
	}
	cryptoComponents.BlockSig = &mock.SignerMock{}
	cryptoComponents.TxSig = &mock.SignerMock{}
	cryptoComponents.BlKeyGen = &mock.KeyGenMock{}
	cryptoComponents.TxKeyGen = &mock.KeyGenMock{}

	genericEpochNotifier := forking.NewGenericEpochNotifier()
	enableEpochsHandler, _ := enablers.NewEnableEpochsHandler(enableEpochsConfig, genericEpochNotifier)
	coreComponents := integrationTests.GetDefaultCoreComponents(enableEpochsHandler, genericEpochNotifier)
	coreComponents.InternalMarshalizerField = integrationTests.TestMarshalizer
	coreComponents.TxMarshalizerField = integrationTests.TestMarshalizer
	coreComponents.HasherField = integrationTests.TestHasher
	coreComponents.AddressPubKeyConverterField = integrationTests.TestAddressPubkeyConverter
	coreComponents.Uint64ByteSliceConverterField = uint64Converter
	coreComponents.PathHandlerField = &testscommon.PathManagerStub{}
	coreComponents.ChainIdCalled = func() string {
		return string(integrationTests.ChainID)
	}
	coreComponents.NodeTypeProviderField = &nodeTypeProviderMock.NodeTypeProviderStub{}
	stops := make(chan endProcess.ArgEndProcess, 8)
	coreComponents.ChanStopNodeProcessField = stops
	coreComponents.HardforkTriggerPubKeyField = []byte("provided hardfork pub key")
	coreComponents.ChainParametersHandlerField = cp
	if supernova {
		coreComponents.EnableRoundsHandlerField = leaders[0].EnableRoundsHandler
	}

	nodesCoordinatorRegistryFactory, _ := nodesCoordinator.NewNodesCoordinatorRegistryFactory(
		integrationTests.TestMarshalizer,
		444,
	)
	interceptorDataVerifierArgs := interceptorsFactory.InterceptedDataVerifierFactoryArgs{
		InterceptedDataVerifierConfig: config.InterceptedDataVerifierConfig{
			EnableCaching: false,
		},
	}
	argsBootstrapHandler := bootstrap.ArgsEpochStartBootstrap{
		NodesCoordinatorRegistryFactory: nodesCoordinatorRegistryFactory,
		CryptoComponentsHolder:          cryptoComponents,
		CoreComponentsHolder:            coreComponents,
		MainMessenger:                   nodeToJoinLate.MainMessenger,
		FullArchiveMessenger:            nodeToJoinLate.FullArchiveMessenger,
		GeneralConfig:                   generalConfig,
		PrefsConfig: config.PreferencesConfig{
			FullArchive: false,
		},
		GenesisShardCoordinator:    genesisShardCoordinator,
		EconomicsData:              nodeToJoinLate.EconomicsData,
		LatestStorageDataProvider:  &mock.LatestStorageDataProviderStub{},
		StorageUnitOpener:          &mock.UnitOpenerStub{},
		GenesisNodesConfig:         nodesConfig,
		Rater:                      &mock.RaterMock{},
		DestinationShardAsObserver: shardID,
		NodeShuffler:               newShuffler(enableEpochsHandler),
		RoundHandler:               roundHandler,
		ArgumentsParser:            smartContract.NewArgumentParser(),
		StatusHandler:              &statusHandlerMock.AppStatusHandlerStub{},
		HeaderIntegrityVerifier:    integrationTests.CreateHeaderIntegrityVerifier(),
		DataSyncerCreator: &scheduledDataSyncer.ScheduledSyncerFactoryStub{
			CreateCalled: func(args *types.ScheduledDataSyncerCreateArgs) (types.ScheduledDataSyncer, error) {
				return &scheduledDataSyncer.ScheduledSyncerStub{
					UpdateSyncDataIfNeededCalled: func(notarizedShardHeader data.ShardHeaderHandler) (data.ShardHeaderHandler, map[string]data.HeaderHandler, map[string]*block.MiniBlock, error) {
						return notarizedShardHeader, nil, nil, nil
					},
					GetRootHashToSyncCalled: func(notarizedShardHeader data.ShardHeaderHandler) []byte {
						return notarizedShardHeader.GetRootHash()
					},
				}, nil
			},
		},
		ScheduledSCRsStorer: genericMocks.NewStorerMock(),
		FlagsConfig: config.ContextFlagsConfig{
			ForceStartFromNetwork: false,
		},
		TrieSyncStatisticsProvider:     &testscommon.SizeSyncStatisticsHandlerStub{},
		StateStatsHandler:              disabled.NewStateStatistics(),
		EnableEpochsHandler:            enableEpochsHandler,
		InterceptedDataVerifierFactory: interceptorsFactory.NewInterceptedDataVerifierFactory(interceptorDataVerifierArgs),
	}

	// The pinned upstream checkout has no DRWA option. Use the same source
	// on both trees, leaving all native fields unchanged.
	drwaField := reflect.ValueOf(&argsBootstrapHandler).Elem().FieldByName("DRWAConfigured")
	drwaConfigured := drwaField.IsValid()
	if supernova {
		require.True(t, drwaConfigured, "managed Supernova recovery must exercise DRWA bootstrap")
	}
	if drwaConfigured {
		require.True(t, drwaField.CanSet())
		drwaField.SetBool(true)
	}
	var bootstrapParams bootstrap.Parameters
	nativeParentDir := "."
	storedEpoch := uint32(0)
	if managed {
		work := t.TempDir()
		db := filepath.Join(work, common.DefaultDBPath, coreComponents.ChainID())
		nativeParentDir = db
		storedEpoch = epoch
		paths, err := pathmanager.NewPathManager(filepath.Join(db, "Epoch_[E]", "Shard_[S]", "[I]"), filepath.Join(db, "Static", "Shard_[S]", "[I]"), db)
		require.NoError(t, err)
		coreComponents.PathHandlerField = paths
		coreComponents.GenesisNodesSetupField = nodesConfig
		coreComponents.EconomicsDataField = argsBootstrapHandler.EconomicsData
		coreComponents.RoundHandlerField = roundHandler
		coreComponents.RaterField = &mock.RaterMock{}
		coreComponents.NodesShufflerField = argsBootstrapHandler.NodeShuffler
		// Use the admitted four-epoch native layout. Scheduled miniblocks
		// are disabled by this fixture.
		generalConfig.StoragePruning.Enabled = true
		generalConfig.StoragePruning.NumActivePersisters = 4
		generalConfig.StoragePruning.NumEpochsToKeep = 4
		factoryArgs := bootstrapFactory.BootstrapComponentsFactoryArgs{
			Config:     generalConfig,
			PrefConfig: config.Preferences{Preferences: prefsConfig}, WorkingDir: work,
			CoreComponents: coreComponents, CryptoComponents: cryptoComponents,
			NetworkComponents: &mock.NetworkComponentsStub{
				Messenger: nodeToJoinLate.MainMessenger, FullArchiveNetworkMessengerField: nodeToJoinLate.FullArchiveMessenger,
			},
			StatusCoreComponents: &componentsStub.StatusCoreComponentsStub{
				TrieSyncStatisticsField: argsBootstrapHandler.TrieSyncStatisticsProvider,
				AppStatusHandlerField:   argsBootstrapHandler.StatusHandler, StateStatsHandlerField: argsBootstrapHandler.StateStatsHandler,
			},
		}
		if drwaConfigured {
			configured := reflect.ValueOf(&factoryArgs).Elem().FieldByName("DRWAConfigured")
			require.True(t, configured.IsValid() && configured.CanSet())
			configured.SetBool(true)
		}
		createBootstrap := func() bootstrap.Parameters {
			factory, err := bootstrapFactory.NewBootstrapComponentsFactory(factoryArgs)
			require.NoError(t, err)
			components, err := bootstrapFactory.NewManagedBootstrapComponents(factory)
			require.NoError(t, err)
			require.NoError(t, components.Create())
			defer func() { require.NoError(t, components.Close()) }()
			params := components.EpochBootstrapParams()
			return bootstrap.Parameters{Epoch: params.Epoch(), SelfShardId: params.SelfShardID(), NumOfShards: params.NumOfShards(), NodesConfig: params.NodesConfig()}
		}
		logLevels := logger.GetLogLevelPattern()
		require.NoError(t, logger.SetLogLevel(logLevels+",epochStart/bootstrap:DEBUG,process/interceptors:DEBUG"))
		defer func() { require.NoError(t, logger.SetLogLevel(logLevels)) }()
		bootstrapParams = createBootstrap()
		if drwaConfigured && inspectReload {
			require.Equal(t, epoch, bootstrapParams.Epoch)
			require.Equal(t, shardID, bootstrapParams.SelfShardId)
			require.Equal(t, epoch-1, bootstrapParams.NodesConfig.GetCurrentEpoch())
			require.Len(t, bootstrapParams.NodesConfig.GetEpochsConfig(), 3)
			require.Contains(t, bootstrapParams.NodesConfig.GetEpochsConfig(), strconv.Itoa(int(epoch-2)))
			t.Log("fresh database produced a complete shard registry")
			qualX16ClearOnlyState(t, work, db, coreComponents.ChainID(), &generalConfig)
			fresh := bootstrapParams
			bootstrapParams = createBootstrap()
			require.Equal(t, fresh, bootstrapParams)
			t.Log("state-only clear and managed restart reproduced the fresh bootstrap registry")
			for _, anchor := range []uint32{epoch, epoch - 1} {
				// A retained source shard differs from the validator's current
				// destination. At anchor 9 its local 8/9 registry can select the
				// destination. At anchor 8 it must reselect with native peers.
				sourceDir := qualX16SeedRetainedShuffle(t, db, generalConfig, shardID, epoch, anchor, round, nodesCoordinatorRegistryFactory)
				bootstrapParams = createBootstrap()
				require.Equal(t, fresh, bootstrapParams)
				require.NoError(t, os.RemoveAll(sourceDir))
				t.Logf("managed retained-shard restart recovered stored epoch %d", anchor)
			}
		}
	} else {
		epochBootstrap, err := bootstrap.NewEpochStartBootstrap(argsBootstrapHandler)
		require.NoError(t, err)
		bootstrapParams, err = epochBootstrap.Bootstrap()
		require.NoError(t, err)
	}
	require.Equal(t, shardID, bootstrapParams.SelfShardId)
	require.Equal(t, epoch, bootstrapParams.Epoch)

	// Check native snapshot selection separately from registry reload.
	// Native bootstrap writes a snapshot with LastRound=0; the ordinary
	// non-recovery selection explicitly requires a committed LastRound.
	// Do not manufacture a runtime bootstrap record to claim a full
	// persisted lifecycle.
	if inspectReload && drwaConfigured {
		provider, err := factory.NewBootstrapDataProvider(integrationTests.TestMarshalizer)
		require.NoError(t, err)
		latest, err := latestData.NewLatestDataProvider(latestData.ArgsLatestDataProvider{
			GeneralConfig: generalConfig, BootstrapDataProvider: provider,
			DirectoryReader: directoryhandler.NewDirectoryReader(), ParentDir: nativeParentDir,
			DefaultEpochString: "Epoch", DefaultShardString: "Shard",
		})
		require.NoError(t, err)
		_, err = latest.Get()
		require.ErrorIs(t, err, storage.ErrBootstrapDataNotFoundInStorage)
		t.Log("native local-only selector refused the bootstrap-only snapshot; no full-restart credit")
	}

	shardC, _ := sharding.NewMultiShardCoordinator(2, shardID)

	storageFactory, err := factory.NewStorageServiceFactory(
		factory.StorageServiceFactoryArgs{
			Config:                        generalConfig,
			PrefsConfig:                   prefsConfig,
			ShardCoordinator:              shardC,
			PathManager:                   coreComponents.PathHandler(),
			EpochStartNotifier:            notifier.NewEpochStartSubscriptionHandler(),
			NodeTypeProvider:              &nodeTypeProviderMock.NodeTypeProviderStub{},
			CurrentEpoch:                  storedEpoch,
			StorageType:                   factory.ProcessStorageService,
			CreateTrieEpochRootHashStorer: false,
			NodeProcessingMode:            common.Normal,
			ManagedPeersHolder:            &testscommon.ManagedPeersHolderStub{},
			StateStatsHandler:             disabled.NewStateStatistics(),
			RetainDRWAReplayHistory:       supernova,
			DRWAReplayHashSize:            integrationTests.TestHasher.Size(),
		},
	)
	require.NoError(t, err)
	storageServiceShard, err := storageFactory.CreateForMeta()
	require.NoError(t, err)
	require.NotNil(t, storageServiceShard)

	defer storageServiceShard.CloseAll()
	if supernova {
		meta, getErr := storageServiceShard.GetStorer(dataRetriever.MetaBlockUnit)
		require.NoError(t, getErr)
		previous, getErr := meta.Get([]byte(core.EpochStartIdentifier(epoch - 1)))
		require.NoError(t, getErr)
		previousStart, decodeErr := process.UnmarshalMetaHeader(integrationTests.TestMarshalizer, previous)
		require.NoError(t, decodeErr)
		hash := previousStart.GetEpochStartHandler().GetEconomicsHandler().GetPrevEpochStartHash()
		retained, getErr := meta.SearchFirst(hash)
		require.NoError(t, getErr)
		oldest, decodeErr := process.UnmarshalMetaHeader(integrationTests.TestMarshalizer, retained)
		require.NoError(t, decodeErr)
		require.Equal(t, epoch-2, oldest.GetEpoch())
		proof, getErr := storageServiceShard.Get(dataRetriever.ProofsUnit, hash)
		require.NoError(t, getErr)
		retainedProof := &block.HeaderProof{}
		require.NoError(t, integrationTests.TestMarshalizer.Unmarshal(retainedProof, proof))
		require.Equal(t, hash, retainedProof.GetHeaderHash())
		require.NoError(t, common.VerifyProofAgainstHeader(retainedProof, oldest))
		t.Logf("managed storage reopened hash-linked epoch %d and its equivalent proof", oldest.GetEpoch())
	}
	bootstrapUnit, err := storageServiceShard.GetStorer(dataRetriever.BootstrapUnit)
	require.NoError(t, err)
	require.NotNil(t, bootstrapUnit)

	bootstrapStorer, err := bootstrapStorage.NewBootstrapStorer(integrationTests.TestMarshalizer, bootstrapUnit)
	require.NoError(t, err)
	require.NotNil(t, bootstrapStorer)

	saved, err := bootstrapStorer.Get(bootstrapStorer.GetHighestRound())
	require.NoError(t, err)
	raw, err := bootstrapUnit.SearchFirst(append([]byte(common.NodesCoordinatorRegistryKeyPrefix), saved.NodesCoordinatorConfigKey...))
	require.NoError(t, err)
	registry, err := nodesCoordinatorRegistryFactory.CreateNodesCoordinatorRegistry(raw)
	require.NoError(t, err)
	require.NotNil(t, bootstrapParams.NodesConfig)
	require.Equal(t, bootstrapParams.NodesConfig.GetCurrentEpoch(), registry.GetCurrentEpoch())
	require.Equal(t, saved.LastHeader.Epoch, registry.GetCurrentEpoch())
	if shardID == core.MetachainShardId {
		require.Equal(t, epoch, registry.GetCurrentEpoch())
		require.Contains(t, registry.GetEpochsConfig(), strconv.Itoa(int(epoch-1)))
		if managed {
			require.NotContains(t, registry.GetEpochsConfig(), strconv.Itoa(int(epoch-2)))
		}
	} else {
		require.Equal(t, epoch-1, registry.GetCurrentEpoch(), "native start in epoch must exercise reported shard-header lag")
	}
	if supernova {
		selected := v3EpochStarts[epoch]
		anchors := selected.GetEpochStartHandler().GetLastFinalizedHeaderHandlers()
		require.Less(t, int(shardID), len(anchors))
		require.Equal(t, shardID, anchors[shardID].GetShardID())
		require.Equal(t, anchors[shardID].GetHeaderHash(), saved.LastHeader.Hash)
		anchor, err := process.GetShardHeaderFromStorage(saved.LastHeader.Hash, integrationTests.TestMarshalizer, storageServiceShard)
		require.NoError(t, err)
		require.True(t, anchor.IsHeaderV3())
		proofs, err := storageServiceShard.GetStorer(dataRetriever.ProofsUnit)
		require.NoError(t, err)
		encodedProof, err := proofs.SearchFirst(saved.LastHeader.Hash)
		require.NoError(t, err)
		var proof block.HeaderProof
		require.NoError(t, integrationTests.TestMarshalizer.Unmarshal(&proof, encodedProof))
		require.NoError(t, common.VerifyProofAgainstHeader(&proof, anchor))
		result, err := common.GetLastBaseExecutionResultHandler(anchor)
		require.NoError(t, err)
		executed, err := process.GetShardHeaderFromStorage(result.GetHeaderHash(), integrationTests.TestMarshalizer, storageServiceShard)
		require.NoError(t, err)
		require.Equal(t, result.GetHeaderNonce(), executed.GetNonce())
		require.Equal(t, result.GetHeaderEpoch(), executed.GetEpoch())
		require.Less(t, executed.GetNonce(), anchor.GetNonce())
		t.Logf("managed V3 native storage has notarized epoch %d nonce %d and carried execution epoch %d nonce %d",
			anchor.GetEpoch(), anchor.GetNonce(), executed.GetEpoch(), executed.GetNonce())
	}
	t.Logf("native bootstrap destination=%d selected=%d stored=%d lastNonce=%d", shardID, epoch, registry.GetCurrentEpoch(), saved.LastHeader.Nonce)

	params := &bootstrapMocks.BootstrapParamsHandlerMock{
		EpochCalled:       func() uint32 { return bootstrapParams.Epoch },
		SelfShardIDCalled: func() uint32 { return bootstrapParams.SelfShardId },
		NumOfShardsCalled: func() uint32 { return bootstrapParams.NumOfShards },
		NodesConfigCalled: func() nodesCoordinator.NodesCoordinatorRegistryHandler { return registry },
	}
	// Subscribe the restored coordinator before further native epochs. The
	// refactored peer records must come from the real processing node's
	// epoch-info owner, not the disconnected late fixture's empty cache.
	source := leaders[numOfShards]
	coordinator, err := bootstrapFactory.CreateNodesCoordinator(
		&testscommon.ShuffleOutCloserStub{}, nodesConfig, prefsConfig,
		source.EpochStartNotifier, cryptoComponents.PubKey,
		integrationTests.TestMarshalizer, integrationTests.TestHasher, &mock.RaterMock{},
		bootstrapUnit, newShuffler(enableEpochsHandler), shardID, params, epoch, stops,
		coreComponents.NodeTypeProvider(), enableEpochsHandler, source.DataPool.CurrentEpochValidatorInfo(),
		nodesCoordinatorRegistryFactory, coreComponents.ChainParametersHandler(),
	)
	require.NoError(t, err)
	if inspectReload {
		epochs := make([]string, 0, len(registry.GetEpochsConfig()))
		for key := range registry.GetEpochsConfig() {
			epochs = append(epochs, key)
		}
		sort.Strings(epochs)
		if drwaConfigured {
			expectedEpochs := []string{strconv.Itoa(int(epoch - 2)), strconv.Itoa(int(epoch - 1)), strconv.Itoa(int(epoch))}
			if epoch < 4 {
				expectedEpochs = append([]string{"0"}, expectedEpochs...)
			}
			require.Equal(t, expectedEpochs, epochs)
			exporter, ok := onlineRegistry.(interface {
				NodesCoordinatorToRegistry(uint32) nodesCoordinator.NodesCoordinatorRegistryHandler
			})
			require.True(t, ok)
			for _, key := range expectedEpochs[len(expectedEpochs)-3:] {
				want, err := json.Marshal(exporter.NodesCoordinatorToRegistry(epoch).GetEpochsConfig()[key])
				require.NoError(t, err)
				got, err := json.Marshal(registry.GetEpochsConfig()[key])
				require.NoError(t, err)
				require.Equal(t, want, got, "epoch %s", key)
			}
		} else {
			expectedEpochs := []string{strconv.Itoa(int(epoch - 1)), strconv.Itoa(int(epoch))}
			if epoch < 4 {
				expectedEpochs = append([]string{"0"}, expectedEpochs...)
			}
			require.Equal(t, expectedEpochs, epochs)
		}
		t.Logf("native rebuilt registry epochs=%v", epochs)
		// Observe the source chain's actual committed interval; this is not
		// a claim that the late node processed these blocks.
		for nonce := saved.LastHeader.Nonce + 1; ; nonce++ {
			headerEpoch, ok := committedShardHeaders[nonce]
			require.True(t, ok, "missing source commit at nonce %d", nonce)
			t.Logf("native source commit after bootstrap anchor nonce=%d epoch=%d", nonce, headerEpoch)
			if headerEpoch == epoch {
				break
			}
			require.Equal(t, epoch-1, headerEpoch)
		}
	}
	// The compatibility selector accepts the old capability only to allow the
	// identical test source to serve as a negative control on 27650d76a8.
	switch ready := coordinator.(type) {
	case interface {
		InstallDRWABootstrapSets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32) error
	}:
		require.NoError(t, ready.InstallDRWABootstrapSets(registry, epoch, bootstrapParams.NumOfShards, shardID))
	case interface {
		InstallDRWABootstrapSets(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32) error
	}:
		require.NoError(t, ready.InstallDRWABootstrapSets(registry, epoch, bootstrapParams.NumOfShards))
	default:
		require.False(t, drwaConfigured, "native readiness capability missing")
	}
	require.NoError(t, coordinator.LoadState(saved.NodesCoordinatorConfigKey))
	native, ok := coordinator.(interface {
		NodesCoordinatorToRegistry(uint32) nodesCoordinator.NodesCoordinatorRegistryHandler
		EpochStartPrepare(data.HeaderHandler, data.BodyHandler)
		EpochStartAction(data.HeaderHandler)
	})
	require.True(t, ok)
	require.Equal(t, registry.GetCurrentEpoch(), native.NodesCoordinatorToRegistry(epoch).GetCurrentEpoch())
	if supernova {
		// Remove only E-2 from a copy of the managed snapshot, so the
		// native reload fails with the same readiness error as the incident.
		withoutHistory, err := nodesCoordinatorRegistryFactory.CreateNodesCoordinatorRegistry(raw)
		require.NoError(t, err)
		legacy, ok := withoutHistory.(*nodesCoordinator.NodesCoordinatorRegistry)
		require.True(t, ok)
		older := strconv.Itoa(int(epoch - 2))
		require.Contains(t, legacy.EpochsConfig, older)
		delete(legacy.EpochsConfig, older)
		encoded, err := nodesCoordinatorRegistryFactory.GetRegistryData(withoutHistory, epoch)
		require.NoError(t, err)
		incompleteKey := []byte("supernova-incomplete-registry")
		require.NoError(t, bootstrapUnit.Put(append([]byte(common.NodesCoordinatorRegistryKeyPrefix), incompleteKey...), encoded))
		before := native.NodesCoordinatorToRegistry(epoch)
		err = coordinator.LoadState(incompleteKey)
		require.ErrorIs(t, err, nodesCoordinator.ErrDRWAEpochReadiness)
		require.ErrorIs(t, err, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
		require.EqualError(t, err, "DRWA epoch validator readiness failed: epoch nodes configuration does not exist epoch="+older)
		require.Equal(t, before, native.NodesCoordinatorToRegistry(epoch))
		require.Equal(t, saved.NodesCoordinatorConfigKey, coordinator.GetSavedStateKey())
		t.Log(err)
	}
	if managed {
		return
	}

	// Advance the same source network; use the actual proposed and committed meta
	// epoch-start headers and bodies, rather than constructing a second registry.
	advanced := uint32(0)
	for rounds := 0; rounds < 35 && advanced < 2; rounds++ {
		integrationTests.UpdateRound(nodes, round)
		var metaHeader data.HeaderHandler
		if active {
			qualR38ProposeActiveRound(t, nodes, leaders, round, nonce, enableEpochsConfig.AndromedaEnableEpoch)
			metaLeader := leaders[numOfShards]
			metaHeader = metaLeader.BlockChain.GetCurrentBlockHeader()
			require.NotNil(t, metaHeader)
			require.Equal(t, nonce, metaHeader.GetNonce())
			qualR38SyncVersionedHeaders(t, nodes, leaders, nonce)
		} else {
			for _, leader := range leaders {
				b, h, _ := leader.ProposeBlock(round, nonce)
				require.NotNil(t, b)
				require.NotNil(t, h)
				leader.WhiteListBody(nodes, b)
				leader.BroadcastBlock(b, h, leader.NodeKeys.MainKey.Pk)
				leader.CommitBlock(b, h)
				if leader.ShardCoordinator.SelfId() == core.MetachainShardId {
					metaHeader = h
				}
			}
			// The upstream harness has pre-Andromeda configuration and therefore no
			// equivalent proofs to broadcast, as in its ProposeBlock helper.
			time.Sleep(integrationTests.StepDelay * time.Duration(1+len(nodes)/3))
			integrationTests.SyncBlock(t, nodes, leaders, round)
		}
		require.NotNil(t, metaHeader)
		if metaHeader.IsStartOfEpochBlock() && metaHeader.GetEpoch() > epoch {
			require.Equal(t, epoch+advanced+1, metaHeader.GetEpoch())
			select {
			case stop := <-stops:
				t.Fatalf("native readiness requested stop at epoch %d: %v", metaHeader.GetEpoch(), stop.Reason)
			default:
			}
			for _, ep := range []uint32{metaHeader.GetEpoch() - 1, metaHeader.GetEpoch()} {
				sets, err := coordinator.GetAllEligibleValidatorsPublicKeys(ep)
				require.NoError(t, err)
				for _, id := range []uint32{0, 1, core.MetachainShardId} {
					require.NotEmpty(t, sets[id])
				}
			}
			require.Equal(t, metaHeader.GetEpoch(), native.NodesCoordinatorToRegistry(metaHeader.GetEpoch()).GetCurrentEpoch())
			// Reload the actual registry written by the native epoch action. A
			// successful current-epoch reload must preserve both set identities.
			stateKey := coordinator.GetSavedStateKey()
			raw, err := bootstrapUnit.SearchFirst(append([]byte(common.NodesCoordinatorRegistryKeyPrefix), stateKey...))
			require.NoError(t, err)
			savedRegistry, err := nodesCoordinatorRegistryFactory.CreateNodesCoordinatorRegistry(raw)
			require.NoError(t, err)
			require.Equal(t, metaHeader.GetEpoch(), savedRegistry.GetCurrentEpoch())
			require.NoError(t, coordinator.LoadState(stateKey))
			require.Equal(t, savedRegistry.GetCurrentEpoch(), native.NodesCoordinatorToRegistry(metaHeader.GetEpoch()).GetCurrentEpoch())
			advanced++
			t.Logf("native post-startup epoch change passed: %d", metaHeader.GetEpoch())
		}
		round = integrationTests.IncrementAndPrintRound(round)
		nonce++
	}
	require.EqualValues(t, 2, advanced)
}

func TestQualR38NativeStartInEpochReadiness(t *testing.T) {
	t.Run("shard", func(t *testing.T) { qualR38StartInEpoch(t, 0, 2, false, false, false) })
	t.Run("meta", func(t *testing.T) { qualR38StartInEpoch(t, core.MetachainShardId, 2, false, false, false) })
}

// TestQualR38NativeLaterEpochReload observes the real epoch-three bootstrap
// registry and the native load boundary. No guard or production path is altered.
func TestQualR38NativeLaterEpochReload(t *testing.T) {
	qualR38StartInEpoch(t, 0, 3, true, false, false)
}

func TestQualR38NativeLaterEpochReloadActiveProfile(t *testing.T) {
	t.Run("shard", func(t *testing.T) { qualR38StartInEpoch(t, 0, 3, true, true, false) })
	t.Run("meta", func(t *testing.T) { qualR38StartInEpoch(t, core.MetachainShardId, 3, false, true, false) })
}

// This source network advances only empty blocks. The late managed bootstrap
// has a fresh native database and uses the ordinary loopback request path.
func TestQualX11ManagedFastShardRecovery(t *testing.T) {
	qualR38StartInEpoch(t, 0, 9, true, true, true)
}

func TestQualX16ManagedFastMetaRecovery(t *testing.T) {
	qualR38StartInEpoch(t, core.MetachainShardId, 3, false, true, true)
}

func TestQualX16ManagedSupernovaShardRecovery(t *testing.T) {
	qualR38StartInEpochWithProfile(t, 0, 9, true, true, true, true)
}

func qualX16SupernovaSourceReady(leaders []*integrationTests.TestProcessorNode, epoch uint32) bool {
	metaNode := leaders[len(leaders)-1]
	meta, ok := metaNode.BlockChain.GetCurrentBlockHeader().(*block.MetaBlockV3)
	if !ok || meta.GetEpoch() != epoch {
		return false
	}
	shardsAtEpoch := make(map[uint32]struct{})
	for _, shardData := range meta.GetShardInfoHandlers() {
		header, err := process.GetShardHeader(shardData.GetHeaderHash(), metaNode.DataPool.Headers(), integrationTests.TestMarshalizer, metaNode.Storage)
		if err != nil || header.GetEpoch() != epoch {
			return false
		}
		shardsAtEpoch[header.GetShardID()] = struct{}{}
	}
	return len(shardsAtEpoch) == len(leaders)-1
}

// The metachain epoch-start notification reaches the shard triggers
// asynchronously. A proposal made by a lagging shard leader can become stale
// before a follower verifies it once that follower's grace period has ended.
// Drive the next source round only after the ordinary nodes see the same
// metachain epoch; the proposal and EXT-1 bootstrap assertions remain intact.
func qualX16WaitSupernovaSourceEpoch(t *testing.T, nodes []*integrationTests.TestProcessorNode, metaLeader *integrationTests.TestProcessorNode) {
	t.Helper()
	require.Eventually(t, func() bool {
		epoch := metaLeader.EpochStartTrigger.MetaEpoch()
		for _, node := range nodes {
			if node.EpochStartTrigger.MetaEpoch() != epoch {
				return false
			}
		}
		return true
	}, 30*time.Second, 20*time.Millisecond, "source epoch triggers did not converge before the next proposal")
}

func qualX16SyncSupernovaSource(t *testing.T, nodes, leaders []*integrationTests.TestProcessorNode, nonce uint64) {
	t.Helper()
	for _, node := range nodes {
		shard := node.ShardCoordinator.SelfId()
		if integrationTests.IsNodeInSlice(node, leaders) {
			header := node.BlockChain.GetCurrentBlockHeader()
			require.NotNil(t, header, "leader of shard %d", shard)
			require.Equal(t, nonce, header.GetNonce(), "leader of shard %d", shard)
			continue
		}
		headers, _, err := node.DataPool.Headers().GetHeadersByNonceAndShardId(nonce, shard)
		require.NoError(t, err, "shard %d nonce %d", shard, nonce)
		require.Len(t, headers, 1)
		header := headers[0]
		body, err := node.GetBlockBody(header)
		require.NoError(t, err)
		if header.IsHeaderV3() {
			require.NoError(t, node.VerifyBlockProposalAndAddToExecutionQueue(body, header), "shard %d nonce %d", shard, nonce)
		} else {
			require.NoError(t, node.BlockProcessor.ProcessBlock(header, body, func() time.Duration { return 5 * time.Second }))
		}
		require.NoError(t, node.BlockProcessor.CommitBlock(header, body))
	}
}

// A synthetic deployment identity and startup commitment exercise the real
// persisted preflight on both sides of the team's Epoch_* plus Static clear.
func qualX16ClearOnlyState(t *testing.T, work, db, chainID string, proposed *config.Config) {
	t.Helper()
	m, h := integrationTests.TestMarshalizer, integrationTests.TestHasher
	header, err := m.Marshal(&block.MetaBlock{ChainID: []byte(chainID), RootHash: h.Compute("synthetic genesis"), RandSeed: []byte{1}})
	require.NoError(t, err)
	genesisHash := h.Compute(string(header))
	domain, err := common.ComputeDRWANetworkDomain([]byte(chainID), genesisHash, h)
	require.NoError(t, err)
	identity, err := m.Marshal(&batch.Batch{Data: [][]byte{
		[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), []byte(chainID), binary.BigEndian.AppendUint32(nil, 0), header, genesisHash, domain,
	}})
	require.NoError(t, err)
	identityPin := sha256.Sum256(identity)
	input := &config.DRWADeploymentIdentityConfig{Path: filepath.Join(work, "identity"), SHA256: hex.EncodeToString(identityPin[:]), MaxBytes: 4096}
	require.NoError(t, os.WriteFile(input.Path, identity, 0600))
	selected := &config.DRWAStartupConfiguration{
		RecordDigest:        sha256.Sum256([]byte("synthetic original record")),
		MainConfigDigest:    sha256.Sum256([]byte("synthetic main config")),
		RestartConfigDigest: sha256.Sum256([]byte("synthetic restart config")),
	}
	startup := &config.DRWAInitialProgrammeStartup{
		Persisted: true, OriginalDatabasePath: db, RecordDigest: selected.RecordDigest,
		SelectedConfiguration: selected, PredecessorConfiguration: selected,
	}
	pathDigest, exclusions := sha256.Sum256([]byte(db)), sha256.Sum256(nil)
	commitment := append([]byte{}, selected.RecordDigest[:]...)
	for _, digest := range [][32]byte{selected.MainConfigDigest, selected.RestartConfigDigest, identityPin, pathDigest, exclusions} {
		commitment = append(commitment, digest[:]...)
	}
	unit, err := leveldb.OpenFile(filepath.Join(db, drwa.DeploymentIdentityRecord), nil)
	require.NoError(t, err)
	require.NoError(t, unit.Put([]byte(drwa.DeploymentIdentityRecord), identity, nil))
	require.NoError(t, unit.Put([]byte("DRWA_STARTUP_CONFIG_COMMITMENT_V1"), commitment, nil))
	require.NoError(t, unit.Close())
	// This preflight binds a separately pinned capture without interpreting its
	// native generation fields; the process factory checks those fields later.
	capture := []byte("synthetic pinned original-generation capture for state-clear preflight")
	capturePath := filepath.Join(db, drwa.DeploymentIdentityRecord, "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
	require.NoError(t, os.WriteFile(capturePath, capture, 0600))
	companion := config.DRWAInitialProgrammeCompanion{PersistedProvenancePin: sha256.Sum256(capture), OriginalRoleBound: true}
	require.NoError(t, processingFactory.CheckDRWARestartIdentity(db, input, startup, companion, proposed))

	entries, err := os.ReadDir(db)
	require.NoError(t, err)
	var removedEpoch, removedStatic bool
	for _, entry := range entries {
		if entry.Name() == "Static" || strings.HasPrefix(entry.Name(), "Epoch_") {
			require.True(t, entry.IsDir())
			require.NoError(t, os.RemoveAll(filepath.Join(db, entry.Name())))
			require.NoDirExists(t, filepath.Join(db, entry.Name()))
			removedStatic = removedStatic || entry.Name() == "Static"
			removedEpoch = removedEpoch || strings.HasPrefix(entry.Name(), "Epoch_")
		}
	}
	require.True(t, removedEpoch, "the native state must exist before the clear")
	require.True(t, removedStatic, "the native Static directory must exist before the clear")
	require.NoError(t, processingFactory.CheckDRWARestartIdentity(db, input, startup, companion, proposed))
	retainedCapture, err := os.ReadFile(capturePath)
	require.NoError(t, err)
	require.Equal(t, capture, retainedCapture)
	t.Log("cleared Epoch_* and Static; native preflight accepted the retained identity and commitment")
}

// Restore a synthetic committed source-shard record over the native writer's
// real epoch-start and trigger records. The complete startup must choose the
// validator's destination again and persist the sets there.
func qualX16SeedRetainedShuffle(
	t *testing.T, db string, cfg config.Config, destination, selected, anchor uint32,
	round uint64, registryFactory nodesCoordinator.NodesCoordinatorRegistryFactory,
) string {
	t.Helper()
	source := destination + 1
	epochDir := filepath.Join(db, "Epoch_"+strconv.Itoa(int(selected)))
	destinationDir := filepath.Join(epochDir, "Shard_"+core.GetShardIDString(destination))
	sourceDir := filepath.Join(epochDir, "Shard_"+core.GetShardIDString(source))
	require.NoError(t, os.Rename(destinationDir, sourceDir))

	m := integrationTests.TestMarshalizer
	provider, err := factory.NewBootstrapDataProvider(m)
	require.NoError(t, err)
	persister, err := factory.NewPersisterFactory(cfg.BootstrapStorage.DB)
	require.NoError(t, err)
	saved, unit, err := provider.LoadForPath(persister, filepath.Join(sourceDir, cfg.BootstrapStorage.DB.FilePath))
	require.NoError(t, err)
	key := append([]byte(common.NodesCoordinatorRegistryKeyPrefix), saved.NodesCoordinatorConfigKey...)
	raw, err := unit.Get(key)
	require.NoError(t, err)
	registry, err := registryFactory.CreateNodesCoordinatorRegistry(raw)
	require.NoError(t, err)
	legacy, ok := registry.(*nodesCoordinator.NodesCoordinatorRegistry)
	require.True(t, ok)
	require.Len(t, legacy.EpochsConfig, 3)
	delete(legacy.EpochsConfig, strconv.Itoa(int(selected-2)))
	require.Len(t, legacy.EpochsConfig, 2)
	registry.SetCurrentEpoch(anchor)
	raw, err = registryFactory.GetRegistryData(registry, selected)
	require.NoError(t, err)
	require.NoError(t, unit.Put(key, raw))

	boot, err := bootstrapStorage.NewBootstrapStorer(m, unit)
	require.NoError(t, err)
	saved.LastHeader.Epoch, saved.LastHeader.ShardId = anchor, source
	require.NoError(t, boot.Put(int64(round-1), *saved))
	require.NoError(t, boot.Put(int64(round), *saved))
	require.NoError(t, unit.Close())
	latest, err := latestData.NewLatestDataProvider(latestData.ArgsLatestDataProvider{
		GeneralConfig: cfg, BootstrapDataProvider: provider, DirectoryReader: directoryhandler.NewDirectoryReader(),
		ParentDir: db, DefaultEpochString: "Epoch", DefaultShardString: "Shard",
	})
	require.NoError(t, err)
	record, err := latest.Get()
	require.NoError(t, err)
	require.Equal(t, source, record.ShardID)
	require.Equal(t, anchor, record.Epoch)
	require.EqualValues(t, round-1, record.LastRound)
	require.Less(t, round-record.EpochStartRound, uint64(10), "the retained epoch start must be recent")
	return sourceDir
}

// The pinned upstream shard helper accepts only Header (not HeaderV2).
// Apply its same native read/process/commit sequence to received versioned
// headers, without altering the upstream harness or its time budgets.
func qualR38SyncVersionedHeaders(t *testing.T, nodes, leaders []*integrationTests.TestProcessorNode, nonce uint64) {
	t.Helper()
	for _, node := range nodes {
		if integrationTests.IsNodeInSlice(node, leaders) {
			continue
		}
		shard := node.ShardCoordinator.SelfId()
		if shard == core.MetachainShardId {
			header, err := node.GetMetaHeader(nonce)
			require.NoError(t, err)
			err = node.SyncNode(nonce)
			if err != nil {
				for _, item := range header.GetShardInfoHandlers() {
					hdr, hdrErr := node.DataPool.Headers().GetHeaderByHash(item.GetHeaderHash())
					if hdrErr != nil {
						t.Logf("meta sync missing shard=%d header=%x err=%v", item.GetShardID(), item.GetHeaderHash(), hdrErr)
						continue
					}
					t.Logf("meta sync shard=%d nonce=%d epoch=%d proof=%v", hdr.GetShardID(), hdr.GetNonce(), hdr.GetEpoch(), node.DataPool.Proofs().HasProof(hdr.GetShardID(), item.GetHeaderHash()))
				}
			}
			require.NoError(t, err)
			continue
		}
		headers, _, err := node.DataPool.Headers().GetHeadersByNonceAndShardId(nonce, shard)
		require.NoError(t, err)
		require.NotEmpty(t, headers)
		header, ok := headers[len(headers)-1].(data.ShardHeaderHandler)
		require.True(t, ok)
		body, err := node.GetBlockBody(header)
		require.NoError(t, err)
		require.NoError(t, node.BlockProcessor.ProcessBlock(header, body, func() time.Duration { return 5 * time.Second }))
		require.NoError(t, node.BlockProcessor.CommitBlock(header, body))
	}
	time.Sleep(integrationTests.StepDelay)
}

// The source's native epoch-transition shard block may be selected by the
// metachain proposal at the same nonce. Its follower still needs the native
// next shard block as a finality attester at the activation boundary
// (headersForBlock.requestMissingFinalityAttestingShardHeaders). The old
// equal-height harness does not let that shard advance before the meta sync
// begins. Produce the real next shard block on its leader, not a fixture
// header or proof, and let the regular round loop catch up afterwards.
func qualR38ProposeActiveRound(t *testing.T, nodes, leaders []*integrationTests.TestProcessorNode, round, nonce uint64, activation uint32) {
	t.Helper()
	due := make([]*integrationTests.TestProcessorNode, 0, len(leaders))
	for _, leader := range leaders {
		header := leader.BlockChain.GetCurrentBlockHeader()
		if header == nil || header.GetNonce() < nonce {
			due = append(due, leader)
		} else {
			require.Equal(t, nonce, header.GetNonce())
		}
	}
	integrationTests.ProposeBlockWithProof(nodes, due, round, nonce)
	for _, leader := range leaders {
		if leader.ShardCoordinator.SelfId() == core.MetachainShardId {
			continue
		}
		header := leader.BlockChain.GetCurrentBlockHeader()
		require.NotNil(t, header)
		if header.GetEpoch() != activation || !header.IsStartOfEpochBlock() || header.GetNonce() != nonce {
			continue
		}
		integrationTests.UpdateRound([]*integrationTests.TestProcessorNode{leader}, round+1)
		integrationTests.ProposeBlockWithProof(nodes, []*integrationTests.TestProcessorNode{leader}, round+1, nonce+1)
		require.Equal(t, nonce+1, leader.BlockChain.GetCurrentBlockHeader().GetNonce())
		t.Logf("native activation attester shard=%d nonce=%d", leader.ShardCoordinator.SelfId(), nonce+1)
	}
}
