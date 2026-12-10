package startInEpoch

import (
	"encoding/json"
	"math/big"
	"os"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	bootstrapFactory "github.com/multiversx/mx-chain-go/factory/bootstrap"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/stretchr/testify/require"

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
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	interceptorsFactory "github.com/multiversx/mx-chain-go/process/interceptors/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/directoryhandler"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/latestData"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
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
func qualR38StartInEpoch(t *testing.T, shardID, epoch uint32, inspectReload bool, activeProfile ...bool) {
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

	active := len(activeProfile) > 0 && activeProfile[0]
	if active {
		enableEpochsConfig.RefactorPeersMiniBlocksEnableEpoch = 1
		enableEpochsConfig.AndromedaEnableEpoch = 1
	}

	nodes := integrationTests.CreateNodesWithEnableEpochs(
		numOfShards,
		numNodesPerShard,
		numMetachainNodes,
		enableEpochsConfig,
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
	integrationTests.MintAllNodes(nodes, initialVal)
	receiverAddress := []byte("12345678901234567890123456789012")

	round := uint64(0)
	nonce := uint64(0)
	round = integrationTests.IncrementAndPrintRound(round)
	nonce++

	time.Sleep(time.Second)

	generalConfig := getGeneralConfig()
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
			return config.ChainParametersByEpochConfig{ShardConsensusGroupSize: 1, MetachainConsensusGroupSize: 1, ShardMinNumNodes: 1, MetachainMinNumNodes: 1}, nil
		},
		CurrentChainParametersCalled: func() config.ChainParametersByEpochConfig {
			return config.ChainParametersByEpochConfig{ShardConsensusGroupSize: 1, MetachainConsensusGroupSize: 1, ShardMinNumNodes: 1, MetachainMinNumNodes: 1}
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
	nrRoundsToPropagateMultiShard := uint64(5)
	if inspectReload || active {
		// At epoch three the native shard transition settles later in the
		// ten-round window. Keep the upstream final-meta-shard epoch assertion
		// intact and wait for its actual propagation before requesting bootstrap.
		nrRoundsToPropagateMultiShard = 8
	}
	for i := uint64(0); i <= (uint64(epoch)*roundsPerEpoch)+nrRoundsToPropagateMultiShard; i++ {
		integrationTests.UpdateRound(nodes, round)
		if active {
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

		for _, node := range nodes {
			integrationTests.CreateAndSendTransaction(node, nodes, sendValue, receiverAddress, "", integrationTests.AdditionalGasLimit)
		}

		time.Sleep(integrationTests.StepDelay)
	}

	time.Sleep(time.Second)

	endOfEpoch.VerifyThatNodesHaveCorrectEpoch(t, epoch, nodes)
	endOfEpoch.VerifyIfAddedShardHeadersAreWithNewEpoch(t, nodes)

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
	if drwaConfigured {
		require.True(t, drwaField.CanSet())
		drwaField.SetBool(true)
	}
	epochStartBootstrap, err := bootstrap.NewEpochStartBootstrap(argsBootstrapHandler)
	require.NoError(t, err)

	bootstrapParams, err := epochStartBootstrap.Bootstrap()
	require.NoError(t, err)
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
			DirectoryReader: directoryhandler.NewDirectoryReader(), ParentDir: ".",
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
			PathManager:                   &testscommon.PathManagerStub{},
			EpochStartNotifier:            notifier.NewEpochStartSubscriptionHandler(),
			NodeTypeProvider:              &nodeTypeProviderMock.NodeTypeProviderStub{},
			CurrentEpoch:                  0,
			StorageType:                   factory.ProcessStorageService,
			CreateTrieEpochRootHashStorer: false,
			NodeProcessingMode:            common.Normal,
			ManagedPeersHolder:            &testscommon.ManagedPeersHolderStub{},
			StateStatsHandler:             disabled.NewStateStatistics(),
		},
	)
	require.NoError(t, err)
	storageServiceShard, err := storageFactory.CreateForMeta()
	require.NoError(t, err)
	require.NotNil(t, storageServiceShard)

	defer storageServiceShard.CloseAll()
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
	} else {
		require.Equal(t, epoch-1, registry.GetCurrentEpoch(), "native start in epoch must exercise reported shard-header lag")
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
			require.Equal(t, []string{"0", "1", "2", "3"}, epochs)
			exporter, ok := onlineRegistry.(interface {
				NodesCoordinatorToRegistry(uint32) nodesCoordinator.NodesCoordinatorRegistryHandler
			})
			require.True(t, ok)
			for _, key := range []string{"1", "2", "3"} {
				want, err := json.Marshal(exporter.NodesCoordinatorToRegistry(epoch).GetEpochsConfig()[key])
				require.NoError(t, err)
				got, err := json.Marshal(registry.GetEpochsConfig()[key])
				require.NoError(t, err)
				require.Equal(t, want, got, "epoch %s", key)
			}
		} else {
			require.Equal(t, []string{"0", "2", "3"}, epochs)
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
	t.Run("shard", func(t *testing.T) { qualR38StartInEpoch(t, 0, 2, false) })
	t.Run("meta", func(t *testing.T) { qualR38StartInEpoch(t, core.MetachainShardId, 2, false) })
}

// TestQualR38NativeLaterEpochReload observes the real epoch-three bootstrap
// registry and the native load boundary. No guard or production path is altered.
func TestQualR38NativeLaterEpochReload(t *testing.T) {
	qualR38StartInEpoch(t, 0, 3, true)
}

func TestQualR38NativeLaterEpochReloadActiveProfile(t *testing.T) {
	t.Run("shard", func(t *testing.T) { qualR38StartInEpoch(t, 0, 3, true, true) })
	t.Run("meta", func(t *testing.T) { qualR38StartInEpoch(t, core.MetachainShardId, 3, false, true) })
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
