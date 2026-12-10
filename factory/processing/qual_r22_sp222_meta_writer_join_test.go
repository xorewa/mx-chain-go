package processing

import (
	"bytes"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/graceperiod"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/aotSelection"
	headersCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/block/headerForBlock"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/estimator"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/missingData"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	testFactory "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
	"math/big"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type r22MetaWriterInput struct {
	Root  []byte
	Nodes []r22MetaTriePair
}

func r22MetaWriterArguments(t *testing.T, chain data.ChainHandler, service dataRetriever.StorageService, pools dataRetriever.PoolsHolder,
	user, peer *state.AccountsDB, fork *processMock.ForkDetectorMock, last data.BaseExecutionResultHandler) blproc.ArgMetaProcessor {
	t.Helper()
	mar, hasher := &marshal.GogoProtoMarshalizer{}, integrationtests.TestHasher
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag, common.AndromedaFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.SupernovaFlag || flag == common.AndromedaFlag
	}
	grace, err := graceperiod.NewEpochChangeGracePeriod([]config.EpochChangeGracePeriodByEpoch{{EnableEpoch: 0, GracePeriodInRounds: 1}})
	require.NoError(t, err)
	round := &testscommon.RoundHandlerMock{
		TimeDurationCalled:         func() time.Duration { return time.Second },
		GetTimeStampForRoundCalled: func(round uint64) uint64 { return (round - 430) * 100 },
	}
	coreComponents := &processMock.CoreComponentsMock{
		IntMarsh: mar, Hash: hasher, UInt64ByteSliceConv: &processMock.Uint64ByteSliceConverterMock{},
		StatusField: &statusHandlerMock.AppStatusHandlerStub{}, RoundField: round,
		ProcessStatusHandlerField: &testscommon.ProcessStatusHandlerStub{}, EpochNotifierField: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandlerField: flags, RoundNotifierField: &epochNotifier.RoundNotifierStub{},
		EnableRoundsHandlerField:           testscommon.NewEnableRoundsHandlerStub(common.SupernovaRoundFlag),
		EpochChangeGracePeriodHandlerField: grace, ProcessConfigsHandlerField: testscommon.GetDefaultProcessConfigsHandler(), ClosingNodeStartedField: &atomic.Bool{},
	}
	shards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	tracker := processMock.NewBlockTrackerMock(shards, map[uint32]data.HeaderHandler{0: &block.Header{ShardID: 0}, 1: &block.Header{ShardID: 1}, 2: &block.Header{ShardID: 2}, core.MetachainShardId: &block.MetaBlock{}})
	txCoordinator := &testscommon.TransactionCoordinatorMock{}
	headerValidator, err := blproc.NewHeaderValidator(blproc.ArgsHeaderValidator{Hasher: hasher, Marshalizer: mar, EnableEpochsHandler: flags})
	require.NoError(t, err)
	headersForBlock, err := headerForBlock.NewHeadersForBlock(headerForBlock.ArgHeadersForBlock{DataPool: pools,
		RequestHandler: &testscommon.RequestHandlerStub{}, EnableEpochsHandler: flags, ShardCoordinator: shards, BlockTracker: tracker,
		TxCoordinator: txCoordinator, RoundHandler: round, ProcessConfigsHandler: testscommon.GetDefaultProcessConfigsHandler()})
	require.NoError(t, err)
	selection, err := blproc.NewMiniBlocksSelectionSession(core.MetachainShardId, mar, hasher)
	require.NoError(t, err)
	results, err := executionTrack.NewExecutionResultsTracker(disabled.NewDisabledStateAccessesCollector())
	require.NoError(t, err)
	require.NoError(t, results.SetLastNotarizedResult(last))
	manager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{BlocksCache: headersCache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{}), ExecutionResultsTracker: results, BlockChain: chain,
		Headers: pools.Headers(), PostProcessTransactions: pools.PostProcessTransactions(), ExecutedMiniBlocks: pools.ExecutedMiniBlocks(), StorageService: service, Marshaller: mar, ShardCoordinator: shards})
	require.NoError(t, err)
	verifier, err := blproc.NewExecutionResultsVerifier(chain, manager)
	require.NoError(t, err)
	inclusion, err := estimator.NewExecutionResultInclusionEstimator(config.ExecutionResultInclusionEstimatorConfig{SafetyMargin: 110, MaxResultsPerBlock: 20}, round, &testscommon.ExecResSizeComputationStub{})
	require.NoError(t, err)
	requester, err := coordinator.NewBlockDataRequester(coordinator.BlockDataRequestArgs{RequestHandler: &testscommon.RequestHandlerStub{}, MiniBlockPool: pools.MiniBlocks(), PreProcessors: containers.NewPreProcessorsContainer(), ShardCoordinator: shards, EnableEpochsHandler: flags})
	require.NoError(t, err)
	missing, err := missingData.NewMissingDataResolver(missingData.ResolverArgs{HeadersPool: pools.Headers(), ProofsPool: pools.Proofs(), RequestHandler: &testscommon.RequestHandlerStub{}, BlockDataRequester: requester, EnableEpochsHandler: flags})
	require.NoError(t, err)
	shardInfo, err := blproc.NewShardInfoCreateData(blproc.ShardInfoCreateDataArgs{EnableEpochsHandler: flags, HeadersPool: pools.Headers(), ProofsPool: pools.Proofs(), PendingMiniBlocksHandler: &processMock.PendingMiniBlocksHandlerStub{}, BlockTracker: tracker, Storage: service, Marshaller: mar})
	require.NoError(t, err)
	return blproc.ArgMetaProcessor{
		ArgBaseProcessor: blproc.ArgBaseProcessor{
			CoreComponents: coreComponents, DataComponents: &processMock.DataComponentsMock{Storage: service, DataPool: pools, BlockChain: chain},
			BootstrapComponents:  &processMock.BootstrapComponentsMock{Coordinator: shards, HdrIntegrityVerifier: &processMock.HeaderIntegrityVerifierStub{}, VersionedHdrFactory: &testscommon.VersionedHeaderFactoryStub{CreateCalled: func(uint32, uint64) data.HeaderHandler { return &block.MetaBlockV3{} }}},
			StatusComponents:     &processMock.StatusComponentsMock{Outport: &outport.OutportStub{}},
			StatusCoreComponents: &testFactory.StatusCoreComponentsStub{AppStatusHandlerField: &statusHandlerMock.AppStatusHandlerStub{}},
			AccountsDB:           map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: user, state.PeerAccountsState: peer},
			AccountsProposal:     user, ForkDetector: fork, NodesCoordinator: shardingMocks.NewNodesCoordinatorMock(),
			FeeHandler: &processMock.FeeAccumulatorStub{}, RequestHandler: &testscommon.RequestHandlerStub{},
			BlockChainHook: &testscommon.BlockChainHookStub{}, TxCoordinator: txCoordinator, EpochStartTrigger: &processMock.EpochStartTriggerStub{},
			HeaderValidator: headerValidator, GasHandler: &processMock.GasHandlerMock{},
			BootStorer:   &processMock.BoostrapStorerMock{PutCalled: func(int64, bootstrapStorage.BootstrapData) error { return nil }},
			BlockTracker: tracker, MiniBlockTracker: &testscommon.MiniBlockTrackerStub{}, BlockSizeThrottler: &processMock.BlockSizeThrottlerStub{},
			HistoryRepository: &dblookupext.HistoryRepositoryStub{}, ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{}, ReceiptsRepository: &testscommon.ReceiptsRepositoryStub{},
			OutportDataProvider: &outport.OutportDataProviderStub{}, BlockProcessingCutoffHandler: &testscommon.BlockProcessingCutoffStub{},
			ManagedPeersHolder: &testscommon.ManagedPeersHolderStub{}, SentSignaturesTracker: &testscommon.SentSignatureTrackerStub{},
			StateAccessesCollector: disabled.NewDisabledStateAccessesCollector(), HeadersForBlock: headersForBlock,
			MiniBlocksSelectionSession: selection, ExecutionResultsVerifier: verifier, MissingDataResolver: missing,
			ExecutionResultsInclusionEstimator: inclusion, GasComputation: &testscommon.GasComputationMock{}, ExecutionManager: manager,
			TxExecutionOrderHandler: &commonMocks.TxExecutionOrderHandlerStub{}, AOTSelector: aotSelection.NewDisabledAOTSelector(), VmContainer: containers.NewVirtualMachinesContainer(),
		},
		SCToProtocol: &processMock.SCToProtocolStub{}, PendingMiniBlocksHandler: &processMock.PendingMiniBlocksHandlerStub{},
		EpochStartDataCreator: &processMock.EpochStartDataCreatorStub{}, EpochEconomics: &processMock.EpochEconomicsStub{},
		EpochRewardsCreator: &testscommon.RewardsCreatorStub{}, EpochValidatorInfoCreator: &testscommon.EpochValidatorInfoCreatorStub{},
		ValidatorStatisticsProcessor: &testscommon.ValidatorStatisticsProcessorStub{RootHashCalled: peer.RootHash},
		EpochSystemSCProcessor:       &testscommon.EpochStartSystemSCStub{}, ShardInfoCreator: shardInfo,
	}
}

func TestQualR22SP222MetaNativeHeaderJoin(t *testing.T) {
	mem := integrationtests.CreateMemUnit()
	accounts := integrationtests.CreateAccountsDB(mem, &enableEpochsHandlerMock.EnableEpochsHandlerStub{})
	qualSP225PopulateGenesisStore(t, accounts, 100, 1<<20, 10)
	root, err := accounts.RootHash()
	require.NoError(t, err)
	var nodes []r22MetaTriePair
	mem.RangeKeys(func(k, v []byte) bool {
		nodes = append(nodes, r22MetaTriePair{Key: bytes.Clone(k), Value: bytes.Clone(v)})
		return true
	})
	sort.Slice(nodes, func(i, j int) bool { return bytes.Compare(nodes[i].Key, nodes[j].Key) < 0 })
	require.NotEmpty(t, nodes)
	r22MetaWrite(t, "R22_JOIN_META_WRITER_INPUT", r22MetaWriterInput{Root: root, Nodes: nodes})
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	userRoot, err := accounts.RootHash()
	require.NoError(t, err)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, integrationtests.TestHasher
	pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, core.MetachainShardId, accounts)
	pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = hasher
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	pcf.coreData.(*factoryMock.CoreComponentsMock).ChainIdCalled = func() string { return "ordinary meta writer fixture" }
	service := pcf.data.StorageService().(*dataRetriever.ChainStorer)
	chain := pcf.data.Blockchain()
	var writes []r22JoinStorageRecord
	var writeMu sync.Mutex
	for unit := dataRetriever.TransactionUnit; unit <= dataRetriever.ExecutionResultsUnit; unit++ {
		storer := testscommon.CreateMemUnit()
		if unit == dataRetriever.MetaBlockUnit || unit == dataRetriever.ProofsUnit || unit == dataRetriever.ExecutionResultsUnit {
			storer = &r22JoinStorageTrace{Storer: storer, unit: unit, records: &writes, mu: &writeMu}
		}
		service.AddStorer(unit, storer)
	}
	pools := dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { _ = pools.Close() })
	genesis := &block.MetaBlock{RootHash: bytes.Clone(userRoot), ChainID: []byte("ordinary meta writer fixture")}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	genesisHash, err := core.CalculateHash(mar, hasher, genesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(genesisHash)
	previous := &block.MetaBlockV3{Nonce: 10, Round: 440, Epoch: 12, TimestampMs: 1000, RandSeed: hasher.Compute("R22 meta previous seed"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult:    &block.BaseExecutionResult{HeaderNonce: 9, HeaderRound: 439, RootHash: userRoot, HeaderHash: hasher.Compute("R22 meta predecessor")},
			ValidatorStatsRootHash: peerRoot, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}}}
	previousHash, err := core.CalculateHash(mar, hasher, previous)
	require.NoError(t, err)
	lastResult := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult:    &block.BaseExecutionResult{HeaderHash: previousHash, HeaderNonce: 10, HeaderRound: 440, HeaderEpoch: 12, RootHash: userRoot},
		ValidatorStatsRootHash: peerRoot, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}}
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(previous, userRoot))
	chain.SetCurrentBlockHeaderHash(previousHash)
	chain.SetLastExecutedBlockHeaderAndRootHash(previous, previousHash, userRoot)
	chain.SetLastExecutionInfo(previous, lastResult)
	pools.Headers().AddHeader(previousHash, previous)
	var settledNonce uint64
	var settledHash []byte
	fork := &processMock.ForkDetectorMock{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return settledNonce, settledHash }}
	args := r22MetaWriterArguments(t, chain, service, pools, accounts, peer, fork, lastResult)
	pcf.data.(*factoryMock.DataComponentsMock).DataPool = pools
	handler, err := pcf.newDRWAFinalityImport(accounts, args.HeaderValidator)
	require.NoError(t, err)
	owner := handler.(*drwaMetaFinalityImport)
	source := owner.FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
	require.Same(t, source, owner.NativeWindowRetention())
	args.DRWAFinalityImport = owner
	proc, err := blproc.NewMetaProcessor(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, proc.Close()) })
	raw := func(value interface{}) []byte { out, e := mar.Marshal(value); require.NoError(t, e); return out }
	commit := func(previous *block.MetaBlockV3, prevHash []byte, nonce, round, timestamp uint64) (*block.MetaBlockV3, []byte, []byte) {
		t.Helper()
		h := &block.MetaBlockV3{Nonce: nonce, Round: round, Epoch: 12, TimestampMs: timestamp, PrevHash: prevHash, PrevRandSeed: previous.RandSeed, RandSeed: hasher.Compute("R22 meta writer seed"),
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: lastResult.ExecutionResult}}
		hraw := raw(h)
		hash := hasher.Compute(string(hraw))
		p := &block.HeaderProof{HeaderHash: hash, HeaderNonce: h.Nonce, HeaderRound: h.Round, HeaderEpoch: h.Epoch, HeaderShardId: core.MetachainShardId}
		require.True(t, pools.Proofs().AddProof(p))
		pools.Headers().AddHeader(hash, h)
		require.NoError(t, proc.CommitBlock(h, &block.Body{}))
		persisted, e := service.Get(dataRetriever.MetaBlockUnit, hash)
		require.NoError(t, e)
		require.Equal(t, hraw, persisted)
		storedProof, e := service.Get(dataRetriever.ProofsUnit, hash)
		require.NoError(t, e)
		require.Equal(t, raw(p), storedProof)
		for _, r := range []struct {
			unit  dataRetriever.UnitType
			value []byte
		}{{dataRetriever.MetaBlockUnit, hraw}, {dataRetriever.ProofsUnit, storedProof}} {
			retained, e := source.retention.read(r.unit, h.Epoch, hash)
			require.NoError(t, e)
			require.Equal(t, r.value, retained)
		}
		return h, hash, storedProof
	}
	first, firstHash, firstProof := commit(previous, previousHash, 11, 441, 1100)
	second, secondHash, secondProof := commit(first, firstHash, 12, 444, 1400)
	settledNonce, settledHash = second.Nonce, secondHash
	proc.PruneTrieAsyncHeader()
	for _, unit := range []dataRetriever.UnitType{dataRetriever.MetaBlockUnit, dataRetriever.ProofsUnit} {
		_, e := source.retention.read(unit, first.Epoch, firstHash)
		require.ErrorIs(t, e, storage.ErrKeyNotFound)
	}
	retained, e := source.retention.read(dataRetriever.MetaBlockUnit, second.Epoch, secondHash)
	require.NoError(t, e)
	require.Equal(t, raw(second), retained)
	beforeRepeat, e := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, e)
	proc.PruneTrieAsyncHeader()
	afterRepeat, e := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, e)
	require.Equal(t, beforeRepeat, afterRepeat)
	for _, r := range []struct {
		unit        dataRetriever.UnitType
		hash, value []byte
	}{
		{dataRetriever.MetaBlockUnit, firstHash, raw(first)}, {dataRetriever.ProofsUnit, firstHash, firstProof},
		{dataRetriever.MetaBlockUnit, secondHash, raw(second)}, {dataRetriever.ProofsUnit, secondHash, secondProof},
	} {
		got, e := service.Get(r.unit, r.hash)
		require.NoError(t, e)
		require.Equal(t, r.value, got)
	}
	got, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, userRoot, got)
	got, err = peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerRoot, got)
	require.Zero(t, accounts.JournalLen())
	require.Zero(t, peer.JournalLen())
	require.Equal(t, []r22JoinStorageRecord{
		{Unit: dataRetriever.MetaBlockUnit, Key: firstHash, Value: raw(first)},
		{Unit: dataRetriever.ProofsUnit, Key: firstHash, Value: firstProof},
		{Unit: dataRetriever.MetaBlockUnit, Key: secondHash, Value: raw(second)},
		{Unit: dataRetriever.ProofsUnit, Key: secondHash, Value: secondProof},
	}, writes)
	r22MetaWrite(t, "R22_JOIN_META_WRITER_OUTPUT", writes)
}
