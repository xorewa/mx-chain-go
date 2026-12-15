package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/graceperiod"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/aotSelection"
	headersCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/block/headerForBlock"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/estimator"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/factory/shard"
	"github.com/multiversx/mx-chain-go/process/missingData"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/rewardTransaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	processorV2 "github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	scrCommon "github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/process/throttle"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	chainMocks "github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	testFactory "github.com/multiversx/mx-chain-go/testscommon/factory"
	guardianMocks "github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
)

// r22JoinShardSnapshot is the exact native transcript. No wall-clock timestamps,
// timing measurements, or error-message normalization appear in it.
type r22JoinShardSnapshot struct {
	Transactions, Logs, PublishedMiniBlocks, OrdinaryTokenValues         [][]byte
	MaxGas, MaxBytes, ProposerBandwidth, ValidatorBandwidth, SelectedGas uint64
	Proposal, Body, Result, Root                                         []byte
	Order                                                                [][]byte
	PostProcess                                                          map[string][]byte
	GasProvided, GasRefunded, GasPenalized, RemainingBandwidth           uint64
	Fees, DevFees                                                        string
	OrdinaryBalances                                                     []string
}

// A paired native transcript for a committed or reverted ordinary block.
type r22JoinShardLifecycle struct {
	BeforeRoot, ProcessedRoot, AfterRoot                             []byte
	BeforeJournal, ProcessedJournal, AfterJournal                    int
	TxOrder                                                          [][]byte
	Proposal, Body, Result                                           []byte
	SenderBefore, RecipientBefore, SenderAfter, RecipientAfter       int64
	PublishedHeader, PublishedProof, PublishedResult, CarryingHeader []byte
	NativeWrites                                                     []r22JoinStorageRecord
}

func r22JoinShardRun(t *testing.T, enabled, saturated, rollback, full bool, epochOverride ...uint32) (r22JoinShardSnapshot, r22JoinShardLifecycle) {
	t.Helper()
	return r24JoinShardRun(t, enabled, saturated, rollback, full, false, epochOverride...)
}

func r24JoinShardRun(t *testing.T, enabled, saturated, rollback, full, localAccounting bool, epochOverride ...uint32) (r22JoinShardSnapshot, r22JoinShardLifecycle) {
	t.Helper()
	return r22JoinShardRunObserve(t, enabled, saturated, rollback, full, localAccounting, nil, epochOverride...)
}

func r22JoinShardRunObserve(t *testing.T, enabled, saturated, rollback, full, localAccounting bool, observe r22ShardHistoryObserver, epochOverride ...uint32) (r22JoinShardSnapshot, r22JoinShardLifecycle) {
	t.Helper()
	return r22JoinShardRunLifecycle(t, enabled, saturated, rollback, full, localAccounting, observe, false, epochOverride...)
}

func r22JoinShardRunLifecycle(t *testing.T, enabled, saturated, rollback, full, localAccounting bool, observe r22ShardHistoryObserver, checkEligibility bool, epochOverride ...uint32) (r22JoinShardSnapshot, r22JoinShardLifecycle) {
	t.Helper()
	blockEpoch := uint32(12)
	if len(epochOverride) != 0 {
		require.Len(t, epochOverride, 1)
		blockEpoch = epochOverride[0]
	}
	var n *qualSP222Shard
	var nativeWrites []r22JoinStorageRecord
	var writeMu sync.Mutex
	if full {
		n = r22JoinNativeShardNode(t, &nativeWrites, &writeMu, blockEpoch)
	} else {
		n = qualSP222ShardNode(t, enabled)
	}
	sender, err := n.store.LoadAccount(n.sender)
	require.NoError(t, err)
	require.NoError(t, sender.(state.UserAccountHandler).AddToBalance(new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)))
	// Fund the mixed control's identifier in every prestate. Without
	// classification the native transfer would therefore succeed.
	token, _, err := sender.(state.UserAccountHandler).RetrieveValue(qualSP225TokenKey(qualSP225Ordinary))
	require.NoError(t, err)
	require.NoError(t, sender.(state.UserAccountHandler).SaveKeyValue(qualSP225TokenKey(qualSP222Fresh), token))
	require.NoError(t, n.store.SaveAccount(sender))
	_, err = n.store.Commit()
	require.NoError(t, err)
	hasher := n.pcf.coreData.Hasher()
	marshaller := &marshal.GogoProtoMarshalizer{}
	shards := n.pcf.bootstrapComponents.ShardCoordinator()
	remote := bytes.Repeat([]byte{3}, 32)
	nativeShards := shards.(*testscommon.ShardsCoordinatorMock)
	originalCompute := nativeShards.ComputeIdCalled
	nativeShards.ComputeIdCalled = func(addr []byte) uint32 {
		if bytes.Equal(addr, remote) {
			return 1
		}
		return originalCompute(addr)
	}
	flags := qualLanetP43Flags()
	flags.AddActiveFlags(common.SupernovaFlag)
	if localAccounting {
		// The pinned transcript deliberately uses a reduced flag set. Use
		// the native fee-era flags for the separate payer conservation case.
		// Do not alter the retained upstream comparator's configuration.
		flags.AddActiveFlags(common.PenalizedTooMuchGasFlag, common.GasPriceModifierFlag)
		flags.GetCurrentEpochCalled = func() uint32 { return blockEpoch }
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
			return epoch == blockEpoch && flags.IsFlagEnabled(flag)
		}
	}
	version := &testscommon.TxVersionCheckerStub{}
	epoch := &epochNotifier.EpochNotifierStub{}
	// Test-only native economics profile; no deferred tariff or limit is selected.
	cfg := testscommon.GetEconomicsConfig()
	cfg.FeeSettings.BlockCapacityOverestimationFactor = 100
	cfg.FeeSettings.PercentDecreaseLimitsStep = 10
	if saturated {
		g := &cfg.FeeSettings.GasLimitSettings[0]
		g.MaxGasLimitPerBlock = "350000"
		g.MaxGasLimitPerMiniBlock = "350000"
		g.MaxGasLimitPerMetaBlock = "350000"
		g.MaxGasLimitPerMetaMiniBlock = "350000"
		g.MaxGasLimitPerTx = "300000"
	}
	for i := range cfg.RewardsSettings.RewardsConfigByEpoch {
		r := &cfg.RewardsSettings.RewardsConfigByEpoch[i]
		r.ProtocolSustainabilityAddress = hex.EncodeToString(n.sender)
		r.EcosystemGrowthAddress = hex.EncodeToString(n.sender)
		r.GrowthDividendAddress = hex.EncodeToString(n.sender)
	}
	fees, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{Economics: &cfg, TxVersionChecker: version, ChainParamsHandler: &chainMocks.ChainParametersHolderMock{}, EpochNotifier: epoch, EnableEpochsHandler: flags, PubkeyConverter: n.pcf.coreData.AddressPubKeyConverter(), ShardCoordinator: shards})
	require.NoError(t, err)
	gracePeriod, err := graceperiod.NewEpochChangeGracePeriod([]config.EpochChangeGracePeriodByEpoch{{EnableEpoch: 0, GracePeriodInRounds: 1}})
	require.NoError(t, err)
	coreComponents := &processMock.CoreComponentsMock{
		IntMarsh: marshaller, Hash: hasher, UInt64ByteSliceConv: &processMock.Uint64ByteSliceConverterMock{},
		StatusField: &statusHandlerMock.AppStatusHandlerStub{}, RoundField: &processMock.RoundHandlerMock{RoundTimeDuration: time.Second},
		ProcessStatusHandlerField: &testscommon.ProcessStatusHandlerStub{}, EpochNotifierField: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandlerField: flags, RoundNotifierField: &epochNotifier.RoundNotifierStub{},
		EnableRoundsHandlerField: testscommon.NewEnableRoundsHandlerStub(common.SupernovaRoundFlag), EpochChangeGracePeriodHandlerField: gracePeriod,
		EconomicsDataField: fees, ProcessConfigsHandlerField: testscommon.GetDefaultProcessConfigsHandler(), ClosingNodeStartedField: &atomic.Bool{},
	}
	if full {
		if observe != nil {
			// The canonical history composition reads the real nonce index;
			// its native writer must use the same codec as the factory reader.
			coreComponents.UInt64ByteSliceConv = n.pcf.coreData.Uint64ByteSliceConverter()
		}
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
			return flag == common.SupernovaFlag || flag == common.AndromedaFlag
		}
		coreComponents.RoundField = &testscommon.RoundHandlerMock{
			TimeDurationCalled:         func() time.Duration { return time.Second },
			GetTimeStampForRoundCalled: func(round uint64) uint64 { return (round - 430) * 100 },
		}
	}
	var chain data.ChainHandler
	if full {
		chain = n.pcf.data.Blockchain()
	} else {
		chain, err = blockchain.NewBlockChain(&statusHandlerMock.AppStatusHandlerStub{})
		require.NoError(t, err)
	}
	root, err := n.store.RootHash()
	require.NoError(t, err)
	proposalStore := n.store
	if full {
		nativeTrie, e := n.store.GetTrie(root)
		require.NoError(t, e)
		flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
		collector := disabled.NewDisabledStateAccessesCollector()
		creator, e := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{Hasher: hasher, Marshaller: marshaller, EnableEpochsHandler: flags, StateAccessesCollector: collector})
		require.NoError(t, e)
		proposalStore, e = state.NewAccountsDB(state.ArgsAccountsDB{Trie: nativeTrie, Hasher: hasher, Marshaller: marshaller, AccountFactory: creator,
			StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), AddressConverter: &testscommon.PubkeyConverterMock{},
			SnapshotsManager: disabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector})
		require.NoError(t, e)
		require.NotSame(t, n.store, proposalStore)
	}
	previousHash := hasher.Compute("R22 oracle predecessor")
	lastResult := &block.BaseExecutionResult{HeaderHash: previousHash, HeaderNonce: 10, HeaderRound: 440, RootHash: root}
	prev := &block.HeaderV3{Nonce: 10, Round: 440, Epoch: blockEpoch, RandSeed: hasher.Compute("R22 oracle seed"),
		LastExecutionResult: &block.ExecutionResultInfo{NotarizedInRound: 440, ExecutionResult: lastResult}}
	if full {
		prev.TimestampMs = 1000
	}
	genesis := &block.Header{}
	if full {
		genesis = &block.Header{ShardID: 0, RootHash: bytes.Clone(root), ChainID: []byte(n.pcf.coreData.ChainID())}
	}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	if full {
		genesisHash, e := core.CalculateHash(marshaller, hasher, genesis)
		require.NoError(t, e)
		chain.SetGenesisHeaderHash(genesisHash)
	}
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(prev, root))
	chain.SetCurrentBlockHeaderHash(previousHash)
	chain.SetLastExecutedBlockHeaderAndRootHash(prev, previousHash, root)
	chain.SetLastExecutionInfo(prev, &block.ExecutionResult{BaseExecutionResult: lastResult})
	pools := dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { _ = pools.Close() })
	if full {
		pools.Headers().AddHeader(previousHash, prev)
	}
	var store dataRetriever.StorageService = &storageStubs.ChainStorerStub{}
	if full {
		store = n.pcf.data.StorageService()
	}
	dataComponents := &processMock.DataComponentsMock{Storage: store, DataPool: pools, BlockChain: chain}
	bootstrap := &processMock.BootstrapComponentsMock{Coordinator: shards, HdrIntegrityVerifier: &processMock.HeaderIntegrityVerifierStub{},
		VersionedHdrFactory: &testscommon.VersionedHeaderFactoryStub{CreateCalled: func(uint32, uint64) data.HeaderHandler { return &block.HeaderV3{} }}}
	status := &processMock.StatusComponentsMock{Outport: &outport.OutportStub{}}

	order := ordering.NewOrderedCollection()
	converter := n.pcf.coreData.AddressPubKeyConverter()
	esdtParser, err := parsers.NewESDTTransferParser(marshaller)
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: n.builtIns, ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags})
	require.NoError(t, err)
	gasHandler, err := preprocess.NewGasComputation(fees, kinds, flags)
	require.NoError(t, err)
	feeAccumulator := postprocess.NewFeeAccumulator()
	interimFactory, err := shard.NewIntermediateProcessorsContainerFactory(shard.ArgsNewIntermediateProcessorsContainerFactory{ShardCoordinator: shards, Marshalizer: marshaller, Hasher: hasher, PubkeyConverter: converter, Store: store, PoolsHolder: pools, EconomicsFee: fees, EnableEpochsHandler: flags, TxExecutionOrderHandler: order})
	require.NoError(t, err)
	intermediates, err := interimFactory.Create()
	require.NoError(t, err)
	scr, err := intermediates.Get(block.SmartContractResultBlock)
	require.NoError(t, err)
	bad, err := intermediates.Get(block.InvalidBlock)
	require.NoError(t, err)
	receipt, err := intermediates.Get(block.ReceiptBlock)
	require.NoError(t, err)
	logs, err := transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{Storer: &storageStubs.StorerStub{}, Marshalizer: marshaller})
	require.NoError(t, err)
	vms := containers.NewVirtualMachinesContainer()
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: hasher, Marshalizer: marshaller, AccountsDB: n.store, BlockChainHook: n.hook, BuiltInFunctions: n.builtIns, PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: scr, BadTxForwarder: bad, TxFeeHandler: feeAccumulator, TxLogsProcessor: logs, EconomicsFee: fees, TxTypeHandler: kinds, GasHandler: gasHandler, EnableEpochsHandler: flags, EnableRoundsHandler: coreComponents.EnableRoundsHandler(), GasSchedule: n.pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache()})
	require.NoError(t, err)
	txProcessor, err := nativeValidation.NewTxProcessor(nativeValidation.ArgsNewTxProcessor{Accounts: n.store, Hasher: hasher, PubkeyConv: converter, Marshalizer: marshaller, SignMarshalizer: marshaller, ShardCoordinator: shards, ScProcessor: contracts, TxFeeHandler: feeAccumulator, TxTypeHandler: kinds, EconomicsFee: fees, ReceiptForwarder: receipt, BadTxForwarder: bad, ArgsParser: smartContract.NewArgumentParser(), ScrForwarder: scr, EnableRoundsHandler: coreComponents.EnableRoundsHandler(), EnableEpochsHandler: flags, TxVersionChecker: version, GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{}, TxLogsProcessor: logs})
	require.NoError(t, err)
	rewards, err := rewardTransaction.NewRewardTxProcessor(n.store, converter, shards, marshaller, hasher)
	require.NoError(t, err)
	startHeaders := map[uint32]data.HeaderHandler{core.MetachainShardId: &block.MetaBlock{}}
	for id := uint32(0); id < shards.NumberOfShards(); id++ {
		startHeaders[id] = &block.Header{ShardID: id}
	}
	tracker := processMock.NewBlockTrackerMock(shards, startHeaders)
	throttler, err := throttle.NewBlockSizeThrottle(1024, 1<<20)
	require.NoError(t, err)
	sizeCompute, err := preprocess.NewBlockSizeComputation(marshaller, throttler, 1<<20)
	require.NoError(t, err)
	proposalSize, err := preprocess.NewBlockSizeComputation(marshaller, throttler, 1<<20)
	require.NoError(t, err)
	balances, err := preprocess.NewBalanceComputation()
	require.NoError(t, err)
	gasComputation, err := blproc.NewGasConsumption(blproc.ArgsGasConsumption{EconomicsFee: fees, ShardCoordinator: shards, GasHandler: gasHandler, BlockCapacityOverestimationFactor: 100, PercentDecreaseLimitsStep: 10, BlockSizeComputation: proposalSize, BlockTracker: tracker})
	require.NoError(t, err)
	scheduled := &testscommon.ScheduledTxsExecutionStub{}
	processed := &testscommon.ProcessedMiniBlocksTrackerStub{}
	req := &testscommon.RequestHandlerStub{}
	preFactory, err := shard.NewPreProcessorsContainerFactory(shard.ArgsPreProcessorsContainerFactory{ShardCoordinator: shards, Store: store, Marshalizer: marshaller, Hasher: hasher, DataPool: pools, PubkeyConverter: converter, Accounts: n.store, AccountsProposal: proposalStore, RequestHandler: req, TxProcessor: txProcessor, ScProcessor: contracts, ScResultProcessor: contracts, RewardsTxProcessor: rewards, EconomicsFee: fees, GasHandler: gasHandler, BlockTracker: tracker, BlockSizeComputation: sizeCompute, BalanceComputation: balances, EnableEpochsHandler: flags, EpochNotifier: epoch, EnableRoundsHandler: coreComponents.EnableRoundsHandler(), RoundNotifier: coreComponents.RoundNotifier(), TxTypeHandler: kinds, ScheduledTxsExecutionHandler: scheduled, ProcessedMiniBlocksTracker: processed, TxExecutionOrderHandler: order, TxCacheSelectionConfig: config.TxCacheSelectionConfig{SelectionMaxNumTxs: 100, SelectionLoopDurationCheckInterval: 10, SelectionGasBandwidthIncreasePercent: 100, SelectionGasBandwidthIncreaseScheduledPercent: 100, SelectionGasRequested: 1500000000}, TxVersionChecker: version})
	require.NoError(t, err)
	preprocessors, err := preFactory.Create()
	require.NoError(t, err)
	proposalPreprocessors, err := preFactory.Create()
	require.NoError(t, err)
	requester, err := coordinator.NewBlockDataRequester(coordinator.BlockDataRequestArgs{RequestHandler: req, MiniBlockPool: pools.MiniBlocks(), PreProcessors: preprocessors, ShardCoordinator: shards, EnableEpochsHandler: flags})
	require.NoError(t, err)
	proposalRequester, err := coordinator.NewBlockDataRequester(coordinator.BlockDataRequestArgs{RequestHandler: req, MiniBlockPool: pools.MiniBlocks(), PreProcessors: proposalPreprocessors, ShardCoordinator: shards, EnableEpochsHandler: flags})
	require.NoError(t, err)
	detector, err := coordinator.NewDoubleTransactionsDetector(coordinator.ArgsDoubleTransactionsDetector{Marshaller: marshaller, Hasher: hasher, EnableEpochsHandler: flags})
	require.NoError(t, err)
	txCoordinator, err := coordinator.NewTransactionCoordinator(coordinator.ArgTransactionCoordinator{Hasher: hasher, Marshalizer: marshaller, ShardCoordinator: shards, Accounts: n.store, DataPool: pools, PreProcessors: preprocessors, PreProcessorsProposal: proposalPreprocessors, InterProcessors: intermediates, GasHandler: gasHandler, FeeHandler: feeAccumulator, BlockSizeComputation: sizeCompute, BalanceComputation: balances, EconomicsFee: fees, TxTypeHandler: kinds, TransactionsLogProcessor: logs, EnableEpochsHandler: flags, EnableRoundsHandler: coreComponents.EnableRoundsHandler(), ScheduledTxsExecutionHandler: scheduled, DoubleTransactionsDetector: detector, ProcessedMiniBlocksTracker: processed, TxExecutionOrderHandler: order, BlockDataRequester: requester, BlockDataRequesterProposal: proposalRequester, GasComputation: gasComputation, AOTSelector: aotSelection.NewDisabledAOTSelector()})
	require.NoError(t, err)

	headerValidator, err := blproc.NewHeaderValidator(blproc.ArgsHeaderValidator{Hasher: hasher, Marshalizer: marshaller,
		EnableEpochsHandler: coreComponents.EnableEpochsHandler()})
	require.NoError(t, err)

	headersForBlock, err := headerForBlock.NewHeadersForBlock(headerForBlock.ArgHeadersForBlock{DataPool: pools,
		RequestHandler: &testscommon.RequestHandlerStub{}, EnableEpochsHandler: coreComponents.EnableEpochsHandler(), ShardCoordinator: shards,
		BlockTracker: tracker, TxCoordinator: txCoordinator, RoundHandler: coreComponents.RoundHandler(),
		ProcessConfigsHandler: testscommon.GetProcessConfigsHandlerWithExtraDelayForRequestBlockInfo(100 * time.Millisecond)})
	require.NoError(t, err)
	selection, err := blproc.NewMiniBlocksSelectionSession(0, marshaller, hasher)
	require.NoError(t, err)
	results, err := executionTrack.NewExecutionResultsTracker(disabled.NewDisabledStateAccessesCollector())
	require.NoError(t, err)
	require.NoError(t, results.SetLastNotarizedResult(&block.ExecutionResult{BaseExecutionResult: lastResult}))
	manager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{
		BlocksCache: headersCache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{}), ExecutionResultsTracker: results, BlockChain: chain,
		Headers: pools.Headers(), PostProcessTransactions: pools.PostProcessTransactions(), ExecutedMiniBlocks: pools.ExecutedMiniBlocks(),
		StorageService: dataComponents.StorageService(), Marshaller: marshaller, ShardCoordinator: shards,
	})
	require.NoError(t, err)
	verifier, err := blproc.NewExecutionResultsVerifier(chain, manager)
	require.NoError(t, err)
	inclusion, err := estimator.NewExecutionResultInclusionEstimator(config.ExecutionResultInclusionEstimatorConfig{SafetyMargin: 110, MaxResultsPerBlock: 20},
		coreComponents.RoundHandler(), &testscommon.ExecResSizeComputationStub{})
	require.NoError(t, err)
	missing, err := missingData.NewMissingDataResolver(missingData.ResolverArgs{HeadersPool: pools.Headers(), ProofsPool: pools.Proofs(),
		RequestHandler: &testscommon.RequestHandlerStub{}, BlockDataRequester: proposalRequester, EnableEpochsHandler: coreComponents.EnableEpochsHandler()})
	require.NoError(t, err)
	var settledNonce uint64
	var settledHash []byte
	fork := &processMock.ForkDetectorMock{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return settledNonce, settledHash }}
	n.pcf.data.(*factoryMock.DataComponentsMock).DataPool = pools
	n.pcf.data.(*factoryMock.DataComponentsMock).Blkc = chain
	if full {
		provider, e := blockInfoProviders.NewFinalBlockInfo(chain)
		require.NoError(t, e)
		wrapper, e := state.NewAccountsDBApi(n.store, provider)
		require.NoError(t, e)
		repo, e := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
		require.NoError(t, e)
		n.pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return n.store }, AccountsRepositoryCalled: func() state.AccountsRepository { return repo }}
	}
	if enabled {
		n.pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = 8
		n.pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes = 1 << 16
	}
	n.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	n.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: shards}
	importer, err := n.pcf.newDRWAFinalityImport(n.store, headerValidator, fork)
	require.NoError(t, err)
	var installed *drwa.FinalityImport
	if enabled {
		require.NotNil(t, importer)
		installed = importer.(*drwa.FinalityImport)
		if full {
			source := installed.EvidenceRetention().(*drwaFinalityEvidence)
			require.NotNil(t, source.history, "the native factory has an authenticated local genesis tuple")
			require.NotNil(t, source.history.registrationSettledHead)
		}
		require.NoError(t, installed.BindRegistrySettlement(n.pcf.drwaShardRegistrySource.(*drwa.ShardRegistry), n.pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
		require.Same(t, installed, n.pcf.drwaFinalityImport)
		if full {
			source := installed.EvidenceRetention().(*drwaFinalityEvidence)
			require.Same(t, source, installed.NativeWindowRetention())
			origins, e := source.registryOrigins(root)
			require.NoError(t, e)
			require.Empty(t, origins)
		}
	} else {
		require.Nil(t, importer)
	}

	arguments := blproc.ArgShardProcessor{
		ArgBaseProcessor: blproc.ArgBaseProcessor{
			CoreComponents: coreComponents, DataComponents: dataComponents, BootstrapComponents: bootstrap, StatusComponents: status,
			StatusCoreComponents: &testFactory.StatusCoreComponentsStub{AppStatusHandlerField: &statusHandlerMock.AppStatusHandlerStub{}},
			AccountsDB:           map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: n.store},
			AccountsProposal:     proposalStore, ForkDetector: fork, NodesCoordinator: shardingMocks.NewNodesCoordinatorMock(),
			FeeHandler: feeAccumulator, RequestHandler: &testscommon.RequestHandlerStub{},
			BlockChainHook: n.hook, TxCoordinator: txCoordinator, EpochStartTrigger: &processMock.EpochStartTriggerStub{EpochCalled: func() uint32 { return 12 }, MetaEpochCalled: func() uint32 { return 12 }},
			HeaderValidator: headerValidator, GasHandler: gasHandler,
			BootStorer:   &processMock.BoostrapStorerMock{PutCalled: func(int64, bootstrapStorage.BootstrapData) error { return nil }},
			BlockTracker: tracker, MiniBlockTracker: &testscommon.MiniBlockTrackerStub{}, BlockSizeThrottler: throttler,
			HistoryRepository: &dblookupext.HistoryRepositoryStub{}, ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{}, ReceiptsRepository: &testscommon.ReceiptsRepositoryStub{},
			OutportDataProvider: &outport.OutportDataProviderStub{}, BlockProcessingCutoffHandler: &testscommon.BlockProcessingCutoffStub{},
			ManagedPeersHolder: &testscommon.ManagedPeersHolderStub{}, SentSignaturesTracker: &testscommon.SentSignatureTrackerStub{},
			StateAccessesCollector: disabled.NewDisabledStateAccessesCollector(), HeadersForBlock: headersForBlock,
			MiniBlocksSelectionSession: selection, ExecutionResultsVerifier: verifier, MissingDataResolver: missing,
			ExecutionResultsInclusionEstimator: inclusion, GasComputation: gasComputation, ExecutionManager: manager,
			TxExecutionOrderHandler: order, AOTSelector: aotSelection.NewDisabledAOTSelector(),
			VmContainer: vms, DRWAClassification: n.handler, DRWAFinalityImport: importer,
		},
	}
	processor, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)
	t.Cleanup(func() { _ = processor.Close() })
	txs := []*transaction.Transaction{
		{Nonce: 0, SndAddr: n.sender, RcvAddr: n.another, Value: big.NewInt(7), GasPrice: 1000000000, GasLimit: 50000, Version: 1},
		{Nonce: 1, SndAddr: n.sender, RcvAddr: n.another, Value: big.NewInt(0), GasPrice: 1000000000, GasLimit: 300000, Version: 1, Data: []byte("ESDTTransfer@" + hex.EncodeToString([]byte(qualSP225Ordinary)) + "@0a")},
	}
	// A real source-shard ordinary ESDT transfer to a second shard; the
	// fixture pins its routing without starting a network.
	txs = append(txs, &transaction.Transaction{Nonce: 2, SndAddr: n.sender, RcvAddr: remote, Value: big.NewInt(0), GasPrice: 1000000000, GasLimit: 300000, Version: 1, Data: []byte("ESDTTransfer@" + hex.EncodeToString([]byte(qualSP225Ordinary)) + "@0a")})

	raw := func(obj interface{}) []byte {
		buf, marshalErr := marshaller.Marshal(obj)
		require.NoError(t, marshalErr)
		return buf
	}
	for _, tx := range txs {
		encoded := raw(tx)
		pools.Transactions().AddData([]byte(hasher.Compute(string(encoded))), tx, len(encoded), process.ShardCacherIdentifier(0, shards.ComputeId(tx.RcvAddr)))
	}
	cache := pools.Transactions().ShardDataStore(process.ShardCacherIdentifier(0, 0)).(*txcache.TxCache)
	require.NoError(t, cache.OnExecutedBlock(prev, root))
	header := &block.HeaderV3{ShardID: 0, Nonce: 11, Round: 441, Epoch: blockEpoch, PrevHash: previousHash, PrevRandSeed: prev.RandSeed, RandSeed: hasher.Compute("R22 oracle next seed")}
	if full {
		header.TimestampMs = 1100
	}
	if enabled {
		if blockEpoch == 12 {
			require.NoError(t, n.pcf.drwaConfigurationCandidate.CheckEnforcedBlock(header.Epoch, header.Round))
		} else {
			require.False(t, n.pcf.drwaConfigurationCandidate.Enabled(header.Epoch, header.Round))
			require.EqualError(t, n.pcf.drwaConfigurationCandidate.CheckEnforcedBlock(header.Epoch, header.Round), "DRWA is inactive for epoch 11 round 441")
		}
	}
	proposed, body, err := processor.CreateBlockProposal(header, func() bool { return true })
	require.NoError(t, err)
	expected := len(txs)
	if saturated {
		expected--
	}
	require.Equal(t, uint32(expected), proposed.GetTxCount(), "positive case MUST select the expected native transactions")
	proposerBandwidth := gasComputation.GetBandwidthForTransactions()
	require.NoError(t, processor.VerifyBlockProposal(proposed, body, func() time.Duration { return time.Second }))
	validatorBandwidth := gasComputation.GetBandwidthForTransactions()
	selectedGas := gasComputation.TotalGasConsumedInSelfShard()
	hraw, braw := raw(proposed), raw(body)
	hash := hasher.Compute(string(hraw))
	life := r22JoinShardLifecycle{BeforeRoot: bytes.Clone(root), BeforeJournal: n.store.JournalLen(),
		Proposal: hraw, Body: braw, SenderBefore: n.balance(t, n.sender, qualSP225Ordinary), RecipientBefore: n.balance(t, n.another, qualSP225Ordinary)}
	require.Zero(t, life.BeforeJournal)
	balance := func(address []byte) *big.Int {
		account, e := n.store.GetExistingAccount(address)
		require.NoError(t, e)
		return new(big.Int).Set(account.(state.UserAccountHandler).GetBalance())
	}
	var payerBefore, recipientBefore *big.Int
	if localAccounting {
		require.True(t, saturated, "only the two local transactions may be selected")
		require.False(t, rollback)
		payerBefore = balance(n.sender)
		recipient, lookupErr := n.store.GetExistingAccount(n.another)
		require.ErrorIs(t, lookupErr, state.ErrAccNotFound)
		require.Nil(t, recipient)
		recipientBefore = big.NewInt(0)
		readRoot, readErr := n.store.RootHash()
		require.NoError(t, readErr)
		require.Equal(t, life.BeforeRoot, readRoot)
		require.Zero(t, n.store.JournalLen())
	}
	if checkEligibility {
		require.Empty(t, proposed.GetExecutionResultsHandlers())
		source := installed.EvidenceRetention().(*drwaFinalityEvidence)
		r22AssertShardResultUnpublished(t, n.store, source, results, proposed, hash, life.BeforeRoot, life.BeforeJournal, &block.ExecutionResult{BaseExecutionResult: lastResult})
		_, found := pools.PostProcessTransactions().Get(common.PrepareOrderedTxHashesKey(hash))
		require.False(t, found, "ordinary execution has not produced an order")
		_, found = pools.PostProcessTransactions().Get(common.PrepareLogEventsKey(hash))
		require.False(t, found, "ordinary execution has not produced logs")
	}
	result, err := processor.ProcessBlockProposal(proposed, hash, body)
	require.NoError(t, err)
	if installed != nil {
		executing, headerBytes, epoch, e := installed.ExecutingBlock()
		require.NoError(t, e)
		require.Equal(t, hash, executing)
		require.Equal(t, hraw, headerBytes)
		require.Equal(t, proposed.GetEpoch(), epoch)
	}
	life.Result = raw(result)
	life.TxOrder = order.GetItems()
	life.ProcessedRoot, err = n.store.RootHash()
	require.NoError(t, err)
	life.ProcessedJournal = n.store.JournalLen()
	require.Positive(t, life.ProcessedJournal)
	require.NotEqual(t, life.BeforeRoot, life.ProcessedRoot)
	if rollback {
		require.NoError(t, processor.RevertBlockProposalState())
		if installed != nil {
			_, _, _, e := installed.ExecutingBlock()
			require.ErrorIs(t, e, drwa.ErrFinalityImport)
		}
		life.AfterRoot, err = n.store.RootHash()
		require.NoError(t, err)
		life.AfterJournal = n.store.JournalLen()
		life.SenderAfter, life.RecipientAfter = n.balance(t, n.sender, qualSP225Ordinary), n.balance(t, n.another, qualSP225Ordinary)
		require.Equal(t, life.BeforeRoot, life.AfterRoot)
		require.Equal(t, life.BeforeJournal, life.AfterJournal)
		require.Equal(t, life.SenderBefore, life.SenderAfter)
		require.Equal(t, life.RecipientBefore, life.RecipientAfter)
		return r22JoinShardSnapshot{}, life
	}
	require.NoError(t, processor.CommitBlockProposalState(proposed, hash))
	if installed != nil {
		_, _, _, e := installed.ExecutingBlock()
		require.ErrorIs(t, e, drwa.ErrFinalityImport)
		require.Empty(t, installed.CommittedObservations())
	}
	committed, err := n.store.RootHash()
	require.NoError(t, err)
	snap := r22JoinShardSnapshot{Proposal: hraw, Body: braw, Result: raw(result), Root: committed, Order: order.GetItems(), GasProvided: gasHandler.TotalGasProvided(), GasRefunded: gasHandler.TotalGasRefunded(), GasPenalized: gasHandler.TotalGasPenalized(), RemainingBandwidth: gasComputation.GetBandwidthForTransactions(), Fees: feeAccumulator.GetAccumulatedFees().String(), DevFees: feeAccumulator.GetDeveloperFees().String(), PostProcess: map[string][]byte{}, OrdinaryBalances: []string{fmt.Sprint(n.balance(t, n.sender, qualSP225Ordinary)), fmt.Sprint(n.balance(t, n.another, qualSP225Ordinary))}}
	expectedOrdinary := []string{"80", "10"}
	if saturated {
		expectedOrdinary[0] = "90"
	}
	require.Equal(t, expectedOrdinary, snap.OrdinaryBalances)
	if localAccounting {
		require.Len(t, snap.Order, 2)
		require.Equal(t, txs[0].Value, new(big.Int).Sub(balance(n.another), recipientBefore))
		charged := feeAccumulator.GetAccumulatedFees()
		require.Positive(t, charged.Sign())
		require.Equal(t, new(big.Int).Add(charged, txs[0].Value), new(big.Int).Sub(payerBefore, balance(n.sender)))
		require.Equal(t, charged, result.(*block.ExecutionResult).GetAccumulatedFees())
	}
	snap.MaxGas = fees.MaxGasLimitPerBlock(0)
	snap.ProposerBandwidth = proposerBandwidth
	snap.ValidatorBandwidth = validatorBandwidth
	snap.SelectedGas = selectedGas
	snap.MaxBytes = uint64(throttler.GetCurrentMaxSize())
	for _, tx := range txs {
		snap.Transactions = append(snap.Transactions, raw(tx))
	}
	for _, address := range [][]byte{n.sender, n.another} {
		account, e := n.store.GetExistingAccount(address)
		require.NoError(t, e)
		value, _, e := account.(state.UserAccountHandler).RetrieveValue(qualSP225TokenKey(qualSP225Ordinary))
		require.NoError(t, e)
		snap.OrdinaryTokenValues = append(snap.OrdinaryTokenValues, value)
	}
	logData, found := pools.PostProcessTransactions().Get(common.PrepareLogEventsKey(hash))
	require.True(t, found)
	for _, entry := range logData.([]data.LogDataHandler) {
		snap.Logs = append(snap.Logs, raw(entry))
	}
	for _, entry := range result.(*block.ExecutionResult).GetMiniBlockHeadersHandlers() {
		value, found := pools.ExecutedMiniBlocks().Get(entry.GetHash())
		require.True(t, found)
		snap.PublishedMiniBlocks = append(snap.PublishedMiniBlocks, value.([]byte))
	}
	require.NotEmpty(t, snap.PublishedMiniBlocks)
	require.NotEmpty(t, snap.Logs)

	// Record the actual publication cache, not a replacement forwarder.
	cachedOrder, found := pools.PostProcessTransactions().Get(common.PrepareOrderedTxHashesKey(hash))
	require.True(t, found)
	require.Equal(t, snap.Order, cachedOrder)
	cached, found := pools.PostProcessTransactions().Get(hash)
	require.True(t, found)
	for typ, txs := range cached.(map[block.Type]map[string]data.TransactionHandler) {
		for k, tx := range txs {
			snap.PostProcess[fmt.Sprintf("%d:%x", typ, k)] = raw(tx)
		}
	}

	if full {
		// A native proof record is supplied exclusively as an ordinary
		// storage serialization input; this fixture asserts no consensus
		// authenticity. Both trees publish the same bytes from their pool.
		proof := &block.HeaderProof{HeaderHash: bytes.Clone(hash), HeaderNonce: proposed.GetNonce(), HeaderRound: proposed.GetRound(), HeaderEpoch: proposed.GetEpoch(), HeaderShardId: proposed.GetShardID(), IsStartOfEpoch: proposed.IsStartOfEpochBlock()}
		require.True(t, pools.Proofs().AddProof(proof))
		pools.Headers().AddHeader(hash, proposed)
		require.NoError(t, processor.CommitBlock(proposed, body))
		life.PublishedHeader, err = store.Get(dataRetriever.BlockHeaderUnit, hash)
		require.NoError(t, err)
		require.Equal(t, hraw, life.PublishedHeader)
		life.PublishedProof, err = store.Get(dataRetriever.ProofsUnit, hash)
		require.NoError(t, err)
		require.Equal(t, raw(proof), life.PublishedProof)
		source := installed.EvidenceRetention().(*drwaFinalityEvidence)
		retained, e := source.retention.read(dataRetriever.BlockHeaderUnit, proposed.GetEpoch(), hash)
		require.NoError(t, e)
		require.Equal(t, hraw, retained)
		retained, e = source.retention.read(dataRetriever.ProofsUnit, proposed.GetEpoch(), hash)
		require.NoError(t, e)
		require.Equal(t, life.PublishedProof, retained)
		if checkEligibility {
			require.Equal(t, hash, result.GetHeaderHash())
			require.Equal(t, proposed.GetNonce(), result.GetHeaderNonce())
			require.Equal(t, proposed.GetRound(), result.GetHeaderRound())
			require.Equal(t, proposed.GetEpoch(), result.GetHeaderEpoch())
			require.Equal(t, committed, result.GetRootHash())
			r22AssertShardResultUnpublished(t, n.store, source, results, proposed, hash, committed, 0, &block.ExecutionResult{BaseExecutionResult: lastResult})
		}
		// Continue the real async-execution sequence with the result
		// returned by ProcessBlockProposal, after successful native commit.
		added, e := results.AddExecutionResult(result)
		require.NoError(t, e)
		require.True(t, added)
		if checkEligibility {
			pending, e := results.GetPendingExecutionResults()
			require.NoError(t, e)
			require.Len(t, pending, 1)
			require.Equal(t, raw(result), raw(pending[0]))
		}
		chain.SetLastExecutionInfo(proposed, result)
		require.NoError(t, processor.OnExecutedBlock(proposed, committed))
		carry := &block.HeaderV3{ShardID: 0, Nonce: 12, Round: 444, Epoch: blockEpoch, TimestampMs: 1400, PrevHash: hash, PrevRandSeed: proposed.GetRandSeed(), RandSeed: hasher.Compute("R22 oracle carrying seed")}
		carrying, carryingBody, e := processor.CreateBlockProposal(carry, func() bool { return false })
		require.NoError(t, e)
		require.Zero(t, carrying.GetTxCount())
		require.Len(t, carrying.GetExecutionResultsHandlers(), 1)
		require.Equal(t, raw(result), raw(carrying.GetExecutionResultsHandlers()[0]))
		if checkEligibility {
			require.NoError(t, verifier.VerifyHeaderExecutionResults(carrying))
			r22AssertShardResultUnpublished(t, n.store, source, results, proposed, hash, committed, 0, &block.ExecutionResult{BaseExecutionResult: lastResult}, result)
		}
		carryingHash := hasher.Compute(string(raw(carrying)))
		proof2 := &block.HeaderProof{HeaderHash: bytes.Clone(carryingHash), HeaderNonce: carrying.GetNonce(), HeaderRound: carrying.GetRound(), HeaderEpoch: carrying.GetEpoch(), HeaderShardId: carrying.GetShardID(), IsStartOfEpoch: carrying.IsStartOfEpochBlock()}
		require.True(t, pools.Proofs().AddProof(proof2))
		pools.Headers().AddHeader(carryingHash, carrying)
		require.NoError(t, processor.CommitBlock(carrying, carryingBody))
		resultStore, e := store.GetStorer(dataRetriever.ExecutionResultsUnit)
		require.NoError(t, e)
		life.PublishedResult, e = resultStore.GetFromEpoch(hash, proposed.GetEpoch())
		require.NoError(t, e)
		require.Equal(t, raw(result), life.PublishedResult)
		life.CarryingHeader, e = store.Get(dataRetriever.BlockHeaderUnit, carryingHash)
		require.NoError(t, e)
		require.Equal(t, raw(carrying), life.CarryingHeader)
		retained, e = source.retention.read(dataRetriever.ExecutionResultsUnit, proposed.GetEpoch(), hash)
		require.NoError(t, e)
		require.Equal(t, life.PublishedResult, retained)

		// SP2-22 22.4-21: the installed public reader must return the
		// actual writer output, including ordinary fee and gas accounting.
		// This is local correspondence, not a paid regulated receipt or
		// proof authentication. Last-use retention is tested separately.
		readerRoot, e := n.store.RootHash()
		require.NoError(t, e)
		readerJournal := n.store.JournalLen()
		readerRetention, e := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, e)
		assertUnchanged := func() {
			root, readErr := n.store.RootHash()
			require.NoError(t, readErr)
			require.Equal(t, readerRoot, root)
			require.Equal(t, readerJournal, n.store.JournalLen())
			retention, readErr := source.retention.store.Get([]byte(finalityRetentionKey))
			require.NoError(t, readErr)
			require.Equal(t, readerRetention, retention)
		}
		observed, e := source.ExecutionResult(hash, proposed.GetEpoch())
		require.NoError(t, e)
		require.Equal(t, life.PublishedResult, observed)
		require.Equal(t, raw(carrying.GetExecutionResultsHandlers()[0]), observed)
		decoded := &block.ExecutionResult{}
		require.NoError(t, source.marshaller.Unmarshal(decoded, observed))
		require.Equal(t, hash, decoded.GetHeaderHash())
		require.Equal(t, proposed.GetEpoch(), decoded.GetHeaderEpoch())
		require.Equal(t, snap.Root, decoded.GetRootHash())
		require.Equal(t, snap.Fees, decoded.GetAccumulatedFees().String())
		require.Equal(t, snap.DevFees, decoded.GetDeveloperFees().String())
		require.GreaterOrEqual(t, snap.GasProvided, snap.GasRefunded+snap.GasPenalized)
		require.Equal(t, snap.GasProvided-snap.GasRefunded-snap.GasPenalized, decoded.GetGasUsed())
		assertUnchanged()

		// Same available record, wrong source epoch: refuse rather than
		// returning native bytes from the fallback storer.
		wrongEpochResult, e := source.ExecutionResult(hash, proposed.GetEpoch()+1)
		require.ErrorIs(t, e, drwa.ErrFinalityImport)
		require.Nil(t, wrongEpochResult)
		assertUnchanged()
		if checkEligibility {
			pending, e := results.GetPendingExecutionResults()
			require.NoError(t, e)
			require.Empty(t, pending)
			confirmed, e := results.GetLastNotarizedExecutionResult()
			require.NoError(t, e)
			require.Equal(t, life.PublishedResult, raw(confirmed))
			after, e := n.store.RootHash()
			require.NoError(t, e)
			require.Equal(t, committed, after)
			require.Zero(t, n.store.JournalLen())
		}
		if observe != nil {
			observe(t, n.store, source, proposed, hash, carrying, carryingHash, committed, life, false)
		}
		// The real prune boundary consumes the actual settled carrying
		// header. An expired observer record is separate from ordinary data.
		settledNonce, settledHash = carrying.GetNonce(), carryingHash
		processor.PruneTrieAsyncHeader()
		for _, unit := range []dataRetriever.UnitType{dataRetriever.BlockHeaderUnit, dataRetriever.ProofsUnit, dataRetriever.ExecutionResultsUnit} {
			_, e = source.retention.read(unit, proposed.GetEpoch(), hash)
			require.ErrorIs(t, e, storage.ErrKeyNotFound)
		}
		today, e := source.retention.read(dataRetriever.BlockHeaderUnit, carrying.GetEpoch(), carryingHash)
		require.NoError(t, e)
		require.Equal(t, life.CarryingHeader, today)
		retainedState, e := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, e)
		processor.PruneTrieAsyncHeader()
		repeated, e := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, e)
		require.Equal(t, retainedState, repeated)
		headerAgain, e := store.Get(dataRetriever.BlockHeaderUnit, hash)
		require.NoError(t, e)
		require.Equal(t, life.PublishedHeader, headerAgain)
		resultAgain, e := resultStore.GetFromEpoch(hash, proposed.GetEpoch())
		require.NoError(t, e)
		require.Equal(t, life.PublishedResult, resultAgain)
		if observe != nil {
			observe(t, n.store, source, proposed, hash, carrying, carryingHash, committed, life, true)
		}
		writeMu.Lock()
		life.NativeWrites = append([]r22JoinStorageRecord(nil), nativeWrites...)
		writeMu.Unlock()
		require.Equal(t, []r22JoinStorageRecord{
			{Unit: dataRetriever.BlockHeaderUnit, Key: hash, Value: life.PublishedHeader},
			{Unit: dataRetriever.ProofsUnit, Key: hash, Value: life.PublishedProof},
			{Unit: dataRetriever.BlockHeaderUnit, Key: carryingHash, Value: life.CarryingHeader},
			{Unit: dataRetriever.ProofsUnit, Key: carryingHash, Value: raw(proof2)},
			{Unit: dataRetriever.ExecutionResultsUnit, Epoch: proposed.GetEpoch(), Key: hash, Value: life.PublishedResult},
		}, life.NativeWrites)
		actualRoot, e := n.store.RootHash()
		require.NoError(t, e)
		require.Equal(t, committed, actualRoot)
		require.Zero(t, n.store.JournalLen())
	}
	life.AfterRoot = committed
	life.AfterJournal = n.store.JournalLen()
	life.SenderAfter, life.RecipientAfter = n.balance(t, n.sender, qualSP225Ordinary), n.balance(t, n.another, qualSP225Ordinary)
	require.Equal(t, life.ProcessedRoot, life.AfterRoot)
	require.Zero(t, life.AfterJournal)
	return snap, life
}

// The input is the same ordinary transaction set as the upstream oracle,
// with native registry-settlement attached on the candidate. The rollback
// calls the real block processor, not a component-level reset.
func TestQualR22SP222ShardBlockJoin(t *testing.T) {
	var snapshots []r22JoinShardSnapshot
	var lifecycles []r22JoinShardLifecycle
	for _, saturated := range []bool{false, true} {
		snap, commit := r22JoinShardRun(t, true, saturated, false, false)
		_, rollback := r22JoinShardRun(t, true, saturated, true, false)
		require.Equal(t, commit.BeforeRoot, rollback.BeforeRoot)
		require.Equal(t, commit.ProcessedRoot, rollback.ProcessedRoot)
		require.Equal(t, commit.Proposal, rollback.Proposal)
		require.Equal(t, commit.Body, rollback.Body)
		require.Equal(t, commit.Result, rollback.Result)
		require.Equal(t, commit.TxOrder, rollback.TxOrder)
		snapshots = append(snapshots, snap)
		lifecycles = append(lifecycles, commit, rollback)
	}
	raw, err := json.MarshalIndent(snapshots, "", "  ")
	require.NoError(t, err)
	pinned, err := os.ReadFile("testdata/fresh19_sp222_block_upstream_5123176d1f.json")
	require.NoError(t, err)
	require.Equal(t, pinned, append(raw, '\n'))
	if path := os.Getenv("R22_JOIN_SHARD_LIFECYCLE"); path != "" {
		data, err := json.MarshalIndent(lifecycles, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, append(data, '\n'), 0600))
	}
}

// Native processor publication and the factory-created retention owner use
// the same native storage service. No network or proof authority is inferred.
func TestQualR22SP222ShardNativeHeaderJoin(t *testing.T) {
	type paired struct {
		Snapshot         r22JoinShardSnapshot
		Commit, Rollback r22JoinShardLifecycle
	}
	var transcripts []paired
	for _, saturated := range []bool{false, true} {
		snap, life := r22JoinShardRun(t, true, saturated, false, true)
		_, rollback := r22JoinShardRun(t, true, saturated, true, true)
		require.Equal(t, life.Proposal, life.PublishedHeader)
		require.Equal(t, life.Proposal, rollback.Proposal)
		require.Equal(t, life.Body, rollback.Body)
		require.Equal(t, life.Result, rollback.Result)
		require.Equal(t, life.TxOrder, rollback.TxOrder)
		require.Equal(t, life.BeforeRoot, rollback.AfterRoot)
		require.Equal(t, life.ProcessedRoot, rollback.ProcessedRoot)
		transcripts = append(transcripts, paired{snap, life, rollback})
	}
	r22MetaWrite(t, "R22_JOIN_SHARD_HEADER", transcripts)
}

func r22JoinNativeShardNode(t *testing.T, writes *[]r22JoinStorageRecord, mu *sync.Mutex, blockEpoch uint32, holderHash ...bool) *qualSP222Shard {
	t.Helper()
	sender, another := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	accounts := qualSP225ShardStore(t, sender)
	pcf := qualSP225Factory(t, 0, true, accounts, integrationtests.CreateInMemoryShardAccountsDB())
	pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = integrationtests.TestHasher
	if len(holderHash) != 0 && holderHash[0] {
		pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = blake2b.NewBlake2b()
	}
	service := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	for unit := dataRetriever.TransactionUnit; unit <= dataRetriever.ExecutionResultsUnit; unit++ {
		storer := testscommon.CreateMemUnit()
		if unit == dataRetriever.BlockHeaderUnit || unit == dataRetriever.ProofsUnit || unit == dataRetriever.ExecutionResultsUnit {
			storer = &r22JoinStorageTrace{Storer: storer, unit: unit, records: writes, mu: mu}
		}
		service.AddStorer(unit, storer)
	}
	service.AddStorer(dataRetriever.GetHdrNonceHashDataUnit(0), testscommon.CreateMemUnit())
	pcf.data.(*factoryMock.DataComponentsMock).Storage = service
	chain, err := blockchain.NewBlockChain(&statusHandlerMock.AppStatusHandlerStub{})
	require.NoError(t, err)
	pcf.data.(*factoryMock.DataComponentsMock).Blkc = chain
	pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock).ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return 0
	}
	effective := qualS1EffectiveConfigs(t)
	pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
	raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n")
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	pcf.drwaDeploymentIdentity = &config.DRWADeploymentIdentityConfig{DB: qualEvidenceDBConfig()}
	pcf.drwaInitialProgrammeStartup.OriginalDatabasePath = t.TempDir()
	pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = 8
	pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes = 1 << 16
	pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
	pcf.coreData.(*factoryMock.CoreComponentsMock).UInt64ByteSliceConv = converter.NewBigEndianConverter()
	flags := pcf.coreData.EnableEpochsHandler().(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.SupernovaFlag || flags.IsFlagEnabled(flag)
	}
	builtIns := qualSP225BuiltIns(t, pcf, accounts)
	handler, err := pcf.installDRWAShardRegistry(accounts, builtIns.BuiltInFunctionContainer())
	require.NoError(t, err)
	f, err := pcf.createVMFactoryShard(accounts, &testscommon.MissingTrieNodesNotifierStub{}, builtIns.BuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(), builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	hook := f.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, builtIns.SetPayableHandler(hook))
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: blockEpoch, Round: 440, Nonce: 5}))
	return &qualSP222Shard{qualSP225Shard: &qualSP225Shard{pcf: pcf, store: accounts, hook: hook, sender: sender, another: another},
		builtIns: builtIns.BuiltInFunctionContainer(), handler: handler}
}

type r22JoinStorageRecord struct {
	Unit       dataRetriever.UnitType
	Epoch      uint32
	Key, Value []byte
}
type r22JoinStorageTrace struct {
	storage.Storer
	unit    dataRetriever.UnitType
	records *[]r22JoinStorageRecord
	mu      *sync.Mutex
}

func (s *r22JoinStorageTrace) record(key, value []byte, epoch uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*s.records = append(*s.records, r22JoinStorageRecord{Unit: s.unit, Epoch: epoch, Key: bytes.Clone(key), Value: bytes.Clone(value)})
}
func (s *r22JoinStorageTrace) Put(key, value []byte) error {
	err := s.Storer.Put(key, value)
	if err == nil {
		s.record(key, value, 0)
	}
	return err
}
func (s *r22JoinStorageTrace) PutInEpoch(key, value []byte, epoch uint32) error {
	err := s.Storer.PutInEpoch(key, value, epoch)
	if err == nil {
		s.record(key, value, epoch)
	}
	return err
}

// Exercise the same full native ordinary proposal, execution, rollback,
// writer and settled-prune sequence in the epoch immediately before DRWA.
func TestQualR22SP222ShardBeforeEnforcementJoin(t *testing.T) {
	type paired struct {
		Snapshot         r22JoinShardSnapshot
		Commit, Rollback r22JoinShardLifecycle
	}
	var transcripts []paired
	for _, saturated := range []bool{false, true} {
		snap, commit := r22JoinShardRun(t, true, saturated, false, true, 11)
		_, rollback := r22JoinShardRun(t, true, saturated, true, true, 11)
		require.Equal(t, commit.BeforeRoot, rollback.AfterRoot)
		require.Equal(t, commit.Proposal, rollback.Proposal)
		require.Equal(t, commit.Body, rollback.Body)
		require.Equal(t, commit.Result, rollback.Result)
		require.Equal(t, commit.TxOrder, rollback.TxOrder)
		require.Equal(t, commit.ProcessedRoot, rollback.ProcessedRoot)
		require.Equal(t, commit.Proposal, commit.PublishedHeader)
		transcripts = append(transcripts, paired{snap, commit, rollback})
	}
	r22MetaWrite(t, "R22_JOIN_SHARD_BEFORE", transcripts)
}
