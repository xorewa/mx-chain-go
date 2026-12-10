package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/graceperiod"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/config"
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
	processorV2 "github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	scrCommon "github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/process/throttle"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	chainMocks "github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	testFactory "github.com/multiversx/mx-chain-go/testscommon/factory"
	guardianMocks "github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
)

// qualR22OrdinarySnapshot is the exact native transcript. No wall-clock timestamps,
// timing measurements, or error-message normalization appear in it.
type qualR22OrdinarySnapshot struct {
	Transactions, Logs, PublishedMiniBlocks, OrdinaryTokenValues         [][]byte
	MaxGas, MaxBytes, ProposerBandwidth, ValidatorBandwidth, SelectedGas uint64
	Proposal, Body, Result, Root                                         []byte
	Order                                                                [][]byte
	PostProcess                                                          map[string][]byte
	GasProvided, GasRefunded, GasPenalized, RemainingBandwidth           uint64
	Fees, DevFees                                                        string
	OrdinaryBalances                                                     []string
}

func qualR22OrdinaryRun(t *testing.T, enabled, mixed, saturated bool) qualR22OrdinarySnapshot {
	t.Helper()
	n := qualSP222ShardNode(t, enabled)
	// Identical prestate of the ordinary accounts; a classified mixed case
	// adds the real registry member through the existing native builtin.
	if mixed {
		require.True(t, enabled)
		require.NoError(t, n.handler.BeginExecution())
		output, _ := qualSP222Registration(t)
		calls := qualSP222Released(t, output, 0)
		require.Len(t, calls, 1)
		call := calls[0]
		_, err := n.hook.ProcessBuiltInFunction(call)
		require.NoError(t, err)
		_, err = n.store.Commit()
		require.NoError(t, err)
		require.NoError(t, n.handler.Committed())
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
	chain, err := blockchain.NewBlockChain(&statusHandlerMock.AppStatusHandlerStub{})
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	previousHash := hasher.Compute("R22 oracle predecessor")
	lastResult := &block.BaseExecutionResult{HeaderHash: previousHash, HeaderNonce: 10, HeaderRound: 440, RootHash: root}
	prev := &block.HeaderV3{Nonce: 10, Round: 440, Epoch: 12, RandSeed: hasher.Compute("R22 oracle seed"),
		LastExecutionResult: &block.ExecutionResultInfo{NotarizedInRound: 440, ExecutionResult: lastResult}}
	require.NoError(t, chain.SetGenesisHeader(&block.Header{}))
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(prev, root))
	chain.SetCurrentBlockHeaderHash(previousHash)
	chain.SetLastExecutedBlockHeaderAndRootHash(prev, previousHash, root)
	chain.SetLastExecutionInfo(prev, &block.ExecutionResult{BaseExecutionResult: lastResult})
	pools := dataMock.NewPoolsHolderMock()
	t.Cleanup(func() { _ = pools.Close() })
	store := &storageStubs.ChainStorerStub{}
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
	preFactory, err := shard.NewPreProcessorsContainerFactory(shard.ArgsPreProcessorsContainerFactory{ShardCoordinator: shards, Store: store, Marshalizer: marshaller, Hasher: hasher, DataPool: pools, PubkeyConverter: converter, Accounts: n.store, AccountsProposal: n.store, RequestHandler: req, TxProcessor: txProcessor, ScProcessor: contracts, ScResultProcessor: contracts, RewardsTxProcessor: rewards, EconomicsFee: fees, GasHandler: gasHandler, BlockTracker: tracker, BlockSizeComputation: sizeCompute, BalanceComputation: balances, EnableEpochsHandler: flags, EpochNotifier: epoch, EnableRoundsHandler: coreComponents.EnableRoundsHandler(), RoundNotifier: coreComponents.RoundNotifier(), TxTypeHandler: kinds, ScheduledTxsExecutionHandler: scheduled, ProcessedMiniBlocksTracker: processed, TxExecutionOrderHandler: order, TxCacheSelectionConfig: config.TxCacheSelectionConfig{SelectionMaxNumTxs: 100, SelectionLoopDurationCheckInterval: 10, SelectionGasBandwidthIncreasePercent: 100, SelectionGasBandwidthIncreaseScheduledPercent: 100, SelectionGasRequested: 1500000000}, TxVersionChecker: version})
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
	n.pcf.data.(*factoryMock.DataComponentsMock).DataPool = pools
	n.pcf.data.(*factoryMock.DataComponentsMock).Blkc = chain
	n.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	n.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: shards}
	importer, err := n.pcf.newDRWAFinalityImport(n.store, headerValidator)
	require.NoError(t, err)
	if enabled {
		require.NotNil(t, importer)
	} else {
		require.Nil(t, importer)
	}

	arguments := blproc.ArgShardProcessor{
		ArgBaseProcessor: blproc.ArgBaseProcessor{
			CoreComponents: coreComponents, DataComponents: dataComponents, BootstrapComponents: bootstrap, StatusComponents: status,
			StatusCoreComponents: &testFactory.StatusCoreComponentsStub{AppStatusHandlerField: &statusHandlerMock.AppStatusHandlerStub{}},
			AccountsDB:           map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: n.store},
			AccountsProposal:     n.store, ForkDetector: &processMock.ForkDetectorMock{}, NodesCoordinator: shardingMocks.NewNodesCoordinatorMock(),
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
	if mixed {
		txs = append(txs, &transaction.Transaction{Nonce: 3, SndAddr: n.sender, RcvAddr: n.another, Value: big.NewInt(0), GasPrice: 1000000000, GasLimit: 300000, Version: 1, Data: []byte("ESDTTransfer@" + hex.EncodeToString([]byte(qualSP222Fresh)) + "@0a")})
	}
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
	header := &block.HeaderV3{ShardID: 0, Nonce: 11, Round: 441, Epoch: 12, PrevHash: previousHash, PrevRandSeed: prev.RandSeed, RandSeed: hasher.Compute("R22 oracle next seed")}
	if enabled {
		require.NoError(t, n.pcf.drwaConfigurationCandidate.CheckEnforcedBlock(header.Epoch, header.Round))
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
	result, err := processor.ProcessBlockProposal(proposed, hash, body)
	require.NoError(t, err)
	require.NoError(t, processor.CommitBlockProposalState(proposed, hash))
	committed, err := n.store.RootHash()
	require.NoError(t, err)
	snap := qualR22OrdinarySnapshot{Proposal: hraw, Body: braw, Result: raw(result), Root: committed, Order: order.GetItems(), GasProvided: gasHandler.TotalGasProvided(), GasRefunded: gasHandler.TotalGasRefunded(), GasPenalized: gasHandler.TotalGasPenalized(), RemainingBandwidth: gasComputation.GetBandwidthForTransactions(), Fees: feeAccumulator.GetAccumulatedFees().String(), DevFees: feeAccumulator.GetDeveloperFees().String(), PostProcess: map[string][]byte{}, OrdinaryBalances: []string{fmt.Sprint(n.balance(t, n.sender, qualSP225Ordinary)), fmt.Sprint(n.balance(t, n.another, qualSP225Ordinary))}}
	expectedOrdinary := []string{"80", "10"}
	if saturated {
		expectedOrdinary[0] = "90"
	}
	require.Equal(t, expectedOrdinary, snap.OrdinaryBalances)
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
	if mixed {
		require.NotEmpty(t, snap.PostProcess)
		require.Equal(t, int64(100), n.balance(t, n.sender, qualSP222Fresh))
		require.Zero(t, n.balance(t, n.another, qualSP222Fresh))
		require.Contains(t, string(snap.Logs[len(snap.Logs)-1]), drwa.ErrRegulatedTokenOperation.Error())
	}
	return snap
}

// The 5bf973accf fixture is retained as a historical DRWA comparison, not
// an upstream oracle. The two ordinary inputs additionally have independent
// execution transcripts from upstream 5123176d1f. This is an offline
// in-process shard fixture, not a network or a full proof of deferred-work
// serviceability. The mixed block has a classified funded token attempt that
// is refused by the existing native gate. There is no admitted continuation.
func TestQualR22OrdinaryByteIdentityOracle(t *testing.T) {
	off := qualR22OrdinaryRun(t, false, false, false)
	on := qualR22OrdinaryRun(t, true, false, false)
	require.Equal(t, off, on)
	mixed := qualR22OrdinaryRun(t, true, true, false)
	require.Equal(t, off.OrdinaryBalances, mixed.OrdinaryBalances)
	require.GreaterOrEqual(t, len(mixed.Order), len(off.Order))
	require.Equal(t, off.Order, mixed.Order[:len(off.Order)])
	require.Equal(t, off.OrdinaryTokenValues, mixed.OrdinaryTokenValues)
	require.GreaterOrEqual(t, len(mixed.PublishedMiniBlocks), len(off.PublishedMiniBlocks))
	require.Equal(t, off.PublishedMiniBlocks, mixed.PublishedMiniBlocks[:len(off.PublishedMiniBlocks)])
	require.Equal(t, off.GasRefunded, mixed.GasRefunded)
	require.Equal(t, off.GasPenalized, mixed.GasPenalized)
	require.Equal(t, off.DevFees, mixed.DevFees)
	require.Equal(t, off.MaxGas, mixed.MaxGas)
	require.Equal(t, off.MaxBytes, mixed.MaxBytes)
	// The additional selected protected attempt consumes exactly its
	// existing transaction gas allowance; no unexplained loss of bandwidth.
	require.Equal(t, mixed.SelectedGas-off.SelectedGas, off.ProposerBandwidth-mixed.ProposerBandwidth)
	require.Equal(t, mixed.SelectedGas-off.SelectedGas, off.ValidatorBandwidth-mixed.ValidatorBandwidth)
	// The protected refusal adds a native error log but must not alter the
	// exact ordinary success log or the relative order of ordinary hashes.
	require.GreaterOrEqual(t, len(mixed.Logs), len(off.Logs))
	require.Equal(t, off.Logs, mixed.Logs[:len(off.Logs)])
	fullOff := qualR22OrdinaryRun(t, false, false, true)
	fullOn := qualR22OrdinaryRun(t, true, false, true)
	require.Equal(t, fullOff, fullOn)
	require.Equal(t, fullOn.MaxGas, fullOn.GasProvided)
	require.Equal(t, off.Order[:len(fullOn.Order)], fullOn.Order)
	snapshots := []qualR22OrdinarySnapshot{off, on, mixed, fullOff, fullOn}
	want, err := os.ReadFile("testdata/r22_ordinary_oracle_5bf973accf.json")
	require.NoError(t, err)
	var baseline []qualR22OrdinarySnapshot
	require.NoError(t, json.Unmarshal(want, &baseline))
	require.Equal(t, baseline, snapshots, "the canonical native bytes and exact economics must match the unchanged base")
	upstream, err := os.ReadFile("testdata/fresh19_sp222_block_upstream_5123176d1f.json")
	require.NoError(t, err)
	require.Equal(t, upstream, qualFresh19TranscriptBytes(t, []qualR22OrdinarySnapshot{off, fullOff}))
	require.Equal(t, upstream, qualFresh19TranscriptBytes(t, []qualR22OrdinarySnapshot{on, fullOn}))

}
