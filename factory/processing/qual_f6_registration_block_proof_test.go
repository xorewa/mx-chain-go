package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/graceperiod"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	proofscache "github.com/multiversx/mx-chain-go/dataRetriever/dataPool/proofsCache"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/aotSelection"
	headersCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/block/headerForBlock"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/estimator"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/missingData"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/receipts"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	testFactory "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	statusHandlerMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts/defaults"
)

// THE LIVE FAULT OF 2 DECEMBER 2026, AT BLOCK LEVEL.
//
// Observed (loopback localnet, node d0d59f2518, package f3-runner-live03):
// the regulated registration 0545aeff..cd7b, sent from execution shard 0
// with gas limit 97,920,400 and 5,982 data bytes, was included in metachain
// block nonce 60; every metachain node failed that block with
// "DRWA execution context unavailable: invalid DRWA native creation: native
// burn normalization not enough gas" and metachain execution stopped. Under
// that package's schedule the call's gas splits into the move-balance part
// 50,000 + 5,982 x 1,500 = 9,023,000, ESDTIssue 50,000,000 and the registry
// delta carriers' quote 20,286,600 + 3 x (2,018,000 + 4,185,600) =
// 38,897,400: exactly the creation and the carriers, nothing for the native
// burn-for-all removal (ESDTOperations 50,000,000) the DRWA creator runs
// inside its journal (drwaRegistration.go, unsetBurnRoleGlobally).
//
// The world: the factory-wired metachain of the cross-shard enrolment test
// (Lane H's lease world: the production factory's owners, the account
// deletion guard, processor version 2, the metachain transaction processor
// and the real transaction preprocessor), given package a3's synthetic
// lifecycle inputs, and around it the REAL metachain block processor
// (blproc.NewMetaProcessor) with the REAL transaction coordinator over that
// preprocessor; every block runs through metaProcessor.ProcessBlockProposal
// and, when it succeeds, CommitBlockProposalState - the async executor's
// sequence (headersExecutor.go). Its remaining collaborators are the block
// package's own mocks (copied from process/drwa/qual_sp224_block_fixture_test
// .go). SET: the live schedule's ESDTIssue and ESDTOperations (50,000,000
// each) on the node's system contracts, through the system-contract
// factory's own gas-schedule change; the carriers' price is the world's.
//
// The registration is signed by an issuer of an execution shard and carries
// the native issuing cost; its gas limit is built as the live one was: the
// move-balance part, ESDTIssue and the carriers' quote, read from the node's
// own funding owner.

// qualF6LiveESDTGas is the live package's gasScheduleV9 MetaChainSystemSCsCost
// ESDTIssue and ESDTOperations (both 50,000,000).
const qualF6LiveESDTGas = 50_000_000

type qualF6Chain struct {
	t        *testing.T
	r        *qualSP238Registering
	w        *qualSP238HLease
	blocks   process.BlockProcessor
	nonce    uint64
	last     data.HeaderHandler
	hash     []byte
	root     []byte
	peerRoot []byte
	round    uint64
	// carriers is the node's quote of the registry delta carriers, as the
	// endpoint reads it (RegistryRegistration.carrierGas).
	carriers uint64
	// move is the move-balance gas of a transaction in this world
	// (its fee handler's ComputeGasLimit).
	move uint64
}

// qualF6NewChain builds the registering world without opening a block: the
// block processor opens every block itself.
func qualF6NewChain(t *testing.T) *qualF6Chain {
	t.Helper()
	return qualF6NewChainOn(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50))
}

func qualF6NewChainOn(t *testing.T, user *state.AccountsDB, configure ...func(*processComponentsFactory)) *qualF6Chain {
	t.Helper()
	return qualF6NewChainOnWithPublication(t, user, nil, configure...)
}

func qualF6NewChainOnWithPublication(t *testing.T, user *state.AccountsDB, publication *r22MetaPublication, configure ...func(*processComponentsFactory)) *qualF6Chain {
	t.Helper()
	r := &qualSP238Registering{t: t}
	// SET: package a3's [DRWASyntheticLifecycle] values, as the enrolment
	// test sets them (test inputs only).
	var feeOwner process.TransactionFeeHandler
	if publication != nil {
		feeOwner = publication.feeOwner
	}
	r.w = qualSP238HLeaseNewWithFeeOwner(t, user, func(pcf *processComponentsFactory) {
		for _, set := range configure {
			set(pcf)
		}
	}, feeOwner, func(pcf *processComponentsFactory) {
		inputs := pcf.drwaRegistrationIngressInputs
		inputs.maxValidity = 596000
		inputs.intentGas, inputs.installGas, inputs.withdrawGas, inputs.cancelGas = 104173600, 194936000, 161289600, 98992000
		inputs.enrolGas, inputs.admitGas = 255404800, 159765600
	})
	w := r.w
	pcf := w.node.pcf
	identity := qualA77Identity(t)
	unit, err := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	qualSP238RegisteringOn(t, r, identity.Domain(), core.FungibleESDT, true)

	// SET: the live ESDTIssue and ESDTOperations on the node's system
	// contracts, through the system-contract factory's own schedule change
	// (every other value stays the world's: one).
	gas := wasmConfig.MakeGasMapForTests()
	defaults.FillGasMapInternal(gas, 1)
	gas["MetaChainSystemSCsCost"]["ESDTIssue"] = qualF6LiveESDTGas
	gas["MetaChainSystemSCsCost"]["ESDTOperations"] = qualF6LiveESDTGas
	scFactory := w.node.factory.(interface {
		SystemSmartContractContainerFactory() vm.SystemSCContainerFactory
	}).SystemSmartContractContainerFactory()
	scFactory.(core.GasScheduleSubscribeHandler).GasScheduleChange(gas)

	c := &qualF6Chain{t: t, r: r, w: w, move: w.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{})}
	c.carriers, err = w.owners.DRWACarrierFunding().Quote(drwa.RegistryDeltaCarrierClass, uint32(w.shards.NumberOfShards()))
	require.NoError(t, err)
	require.NotZero(t, c.carriers)

	_, err = w.node.peer.Commit()
	require.NoError(t, err)
	c.root, err = w.node.user.Commit()
	require.NoError(t, err)
	c.peerRoot, err = w.node.peer.RootHash()
	require.NoError(t, err)
	// SET: the epoch-start header of the enforcement epoch on the node's hook,
	// as qualSP224Evaluate sets it.
	start := &block.MetaBlockV3{Nonce: 49, Round: 499, Epoch: 12, TimestampMs: qualSP238BlockTime - 1000, ChainID: []byte("inert-chain")}
	if publication != nil {
		publication.completeStart(c, start)
	}
	require.NoError(t, w.node.hook.SetEpochStartHeader(start))
	c.last, c.nonce, c.round = start, 49, 499
	c.hash = c.hashOf(start)
	if publication == nil {
		c.blocks = c.newMetaProcessor()
	} else {
		c.blocks = c.newMetaProcessor(publication)
	}
	return c
}

func (c *qualF6Chain) hashOf(h data.HeaderHandler) []byte {
	raw, err := c.w.source.ProtoMarshalizer.Marshal(h)
	require.NoError(c.t, err)
	return c.w.source.Hasher.Compute(string(raw))
}

// original signs a call with the given gas limit (originalWithValue with the
// limit as a parameter) and has the real intercepted transaction check it.
func (c *qualF6Chain) original(key crypto.PrivateKey, sender []byte, nonce uint64, value *big.Int, gasLimit uint64, call string) (*transaction.Transaction, []byte, *nativeValidation.NativeValidationReceipt) {
	t, s := c.t, c.w.source
	t.Helper()
	tx := &transaction.Transaction{Nonce: nonce, SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: value,
		GasPrice: 1, GasLimit: gasLimit, Data: []byte(call), ChainID: []byte(s.ChainID), Version: 1}
	message, err := tx.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = s.Signer.Sign(key, message)
	require.NoError(t, err)
	encoded, err := s.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := nativeValidation.NewInterceptedTransaction(encoded, s.ProtoMarshalizer, s.SignMarshalizer, s.Hasher, s.KeyGen, s.Signer,
		s.Converter, s.Coordinator, s.FeeHandler, s.VerifiedTransactions, s.ArgsParser, []byte(s.ChainID), false, s.TxSignHasher, s.VersionChecker,
		s.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	return intercepted.Transaction().(*transaction.Transaction), intercepted.Hash(), intercepted.NativeValidationReceipt()
}

// pool pools a checked original with its receipt and returns the miniblock
// that carries it from the sender's shard to the metachain.
func (c *qualF6Chain) pool(sender []byte, tx *transaction.Transaction, hash []byte, receipt *nativeValidation.NativeValidationReceipt) *block.MiniBlock {
	shard := c.w.shards.ComputeId(sender)
	require.NotEqual(c.t, core.MetachainShardId, shard, "an original from an execution shard")
	encoded, err := c.w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(c.t, err)
	c.w.pool.AddDataWithNativeValidationReceipt(hash, tx, len(encoded), process.ShardCacherIdentifier(shard, core.MetachainShardId), receipt)
	return &block.MiniBlock{SenderShardID: shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{hash}}
}

// next is the next metachain block over the last executed one.
func (c *qualF6Chain) next() (*block.MetaBlockV3, []byte) {
	c.round++
	header := &block.MetaBlockV3{Nonce: c.nonce + 1, Round: c.round, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("inert-chain"),
		PrevHash: bytes.Clone(c.hash),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult:    &block.BaseExecutionResult{HeaderHash: bytes.Clone(c.hash), HeaderNonce: c.nonce, RootHash: bytes.Clone(c.root)},
			ValidatorStatsRootHash: bytes.Clone(c.peerRoot), AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}}}
	return header, c.hashOf(header)
}

// execute runs one block through ProcessBlockProposal and, on success,
// CommitBlockProposalState (the async executor's sequence).
func (c *qualF6Chain) execute(header *block.MetaBlockV3, hash []byte, miniBlocks ...*block.MiniBlock) error {
	c.t.Helper()
	body := &block.Body{MiniBlocks: miniBlocks}
	_, err := c.blocks.ProcessBlockProposal(header, hash, body)
	if err != nil {
		return err
	}
	require.NoError(c.t, c.blocks.(interface {
		CommitBlockProposalState(data.HeaderHandler, []byte) error
	}).CommitBlockProposalState(header, hash))
	c.last, c.hash, c.nonce = header, hash, header.Nonce
	c.root, err = c.w.node.user.RootHash()
	require.NoError(c.t, err)
	c.peerRoot, err = c.w.node.peer.RootHash()
	require.NoError(c.t, err)
	return nil
}

// newMetaProcessor builds the real metachain block processor around the
// world: its accounts, hook, VM container, classification and finality
// import owners and a real transaction coordinator over the world's
// transaction preprocessor. The other arguments are the block package's own
// mock set (process/drwa/qual_sp224_block_fixture_test.go).
func (c *qualF6Chain) newMetaProcessor(publication ...*r22MetaPublication) process.BlockProcessor {
	t, w := c.t, c.w
	flags := w.source.EnableEpochsHandler
	marshaller := &marshal.GogoProtoMarshalizer{}
	gracePeriod, err := graceperiod.NewEpochChangeGracePeriod([]config.EpochChangeGracePeriodByEpoch{{EnableEpoch: 0, GracePeriodInRounds: 1}})
	require.NoError(t, err)
	coreComponents := &processMock.CoreComponentsMock{
		IntMarsh: marshaller, Hash: w.source.Hasher, UInt64ByteSliceConv: &processMock.Uint64ByteSliceConverterMock{},
		StatusField: &statusHandlerMock.AppStatusHandlerStub{}, RoundField: &processMock.RoundHandlerMock{RoundTimeDuration: time.Second},
		ProcessStatusHandlerField: &testscommon.ProcessStatusHandlerStub{}, EpochNotifierField: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandlerField: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), RoundNotifierField: &epochNotifier.RoundNotifierStub{},
		EnableRoundsHandlerField: &testscommon.EnableRoundsHandlerStub{}, EpochChangeGracePeriodHandlerField: gracePeriod,
		ProcessConfigsHandlerField: testscommon.GetDefaultProcessConfigsHandler(), ClosingNodeStartedField: &atomic.Bool{},
	}
	var chain data.ChainHandler = &testscommon.ChainHandlerStub{
		GetGenesisHeaderCalled:           func() data.HeaderHandler { return &block.MetaBlock{Nonce: 0} },
		GetLastExecutedBlockInfoCalled:   func() (uint64, []byte, []byte) { return c.nonce, c.hash, c.root },
		GetLastExecutedBlockHeaderCalled: func() data.HeaderHandler { return c.last },
		GetCurrentBlockHeaderCalled:      func() data.HeaderHandler { return c.last },
		GetLastExecutedBlockHeaderAndInfoCalled: func() (data.HeaderHandler, []byte, []byte) {
			return c.last, c.hash, c.root
		},
		GetLastExecutionResultCalled: func() data.BaseExecutionResultHandler {
			return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult:    &block.BaseExecutionResult{HeaderHash: c.hash, HeaderNonce: c.nonce, RootHash: c.root},
				ValidatorStatsRootHash: c.peerRoot, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}}
		},
	}
	var pools dataRetriever.PoolsHolder = qualF6DataPool()
	var service dataRetriever.StorageService = &storageStubs.ChainStorerStub{}
	if len(publication) != 0 {
		pub := publication[0]
		pub.initialize(t, c)
		chain, pools, service = pub.chain, pub.pools, pub.service
		// Publication and accepted-history readback must use the same native
		// nonce-index encoding, rather than the non-storage fixture mock.
		coreComponents.UInt64ByteSliceConv = w.node.pcf.coreData.Uint64ByteSliceConverter()
		coreComponents.RoundField = &testscommon.RoundHandlerMock{
			TimeDurationCalled:         func() time.Duration { return time.Second },
			GetTimeStampForRoundCalled: func(round uint64) uint64 { return uint64(int64(qualSP238BlockTime) + (int64(round)-500)*1000) },
		}
		coreComponents.EnableEpochsHandlerField = w.node.pcf.coreData.EnableEpochsHandler()
	}
	dataComponents := &processMock.DataComponentsMock{Storage: service, DataPool: pools, BlockChain: chain}
	bootstrap := &processMock.BootstrapComponentsMock{Coordinator: w.shards, HdrIntegrityVerifier: &processMock.HeaderIntegrityVerifierStub{},
		VersionedHdrFactory: &testscommon.VersionedHeaderFactoryStub{CreateCalled: func(uint32, uint64) data.HeaderHandler { return &block.MetaBlockV3{} }}}
	status := &processMock.StatusComponentsMock{Outport: &outport.OutportStub{}}

	// The world's transaction preprocessor, in the coordinator's containers.
	preprocessors := containers.NewPreProcessorsContainer()
	require.NoError(t, preprocessors.Add(block.TxBlock, w.pre))
	requesterArgs := coordinator.BlockDataRequestArgs{RequestHandler: &testscommon.RequestHandlerStub{}, MiniBlockPool: pools.MiniBlocks(),
		PreProcessors: preprocessors, ShardCoordinator: w.shards, EnableEpochsHandler: flags}
	requester, err := coordinator.NewBlockDataRequester(requesterArgs)
	require.NoError(t, err)
	proposalRequester, err := coordinator.NewBlockDataRequester(requesterArgs)
	require.NoError(t, err)
	esdtParser, err := parsers.NewESDTTransferParser(marshaller)
	require.NoError(t, err)
	builtIns := w.node.hook.GetBuiltinFunctionsContainer()
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: w.source.Converter, ShardCoordinator: w.shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	gasComputation := &testscommon.GasComputationMock{
		AddIncomingMiniBlocksCalled: func(miniBlocks []data.MiniBlockHeaderHandler, _ map[string][]data.TransactionHandler) (int, int, error) {
			return len(miniBlocks) - 1, 0, nil
		},
		AddOutgoingTransactionsCalled: func(txHashes [][]byte, _ []data.TransactionHandler, _ bool) ([][]byte, []data.MiniBlockHeaderHandler, error) {
			return txHashes, nil, nil
		},
	}
	var coordinatorFees process.TransactionFeeHandler = &processMock.FeeAccumulatorStub{}
	var blockFees process.TransactionFeeHandler = &processMock.FeeAccumulatorStub{}
	if len(publication) != 0 && publication[0].feeOwner != nil {
		coordinatorFees = publication[0].feeOwner
		blockFees = publication[0].feeOwner
	}
	txCoordinator, err := coordinator.NewTransactionCoordinator(coordinator.ArgTransactionCoordinator{
		Hasher: w.source.Hasher, Marshalizer: marshaller, ShardCoordinator: w.shards, Accounts: w.node.user, DataPool: pools,
		PreProcessors: preprocessors, PreProcessorsProposal: preprocessors, InterProcessors: &processMock.InterimProcessorContainerMock{KeysCalled: func() []block.Type { return []block.Type{block.InvalidBlock} }},
		GasHandler: &testscommon.GasHandlerStub{}, FeeHandler: coordinatorFees,
		BlockSizeComputation: &testscommon.BlockSizeComputationStub{}, BalanceComputation: &testscommon.BalanceComputationStub{},
		EconomicsFee: w.source.FeeHandler.(process.FeeHandler), TxTypeHandler: kinds, TransactionsLogProcessor: &processMock.TxLogsProcessorStub{},
		EnableEpochsHandler: flags, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{}, DoubleTransactionsDetector: &testscommon.DoubleTransactionsDetector{},
		ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{}, TxExecutionOrderHandler: &commonMocks.TxExecutionOrderHandlerStub{},
		BlockDataRequester: requester, BlockDataRequesterProposal: proposalRequester, GasComputation: gasComputation,
		AOTSelector: aotSelection.NewDisabledAOTSelector(),
	})
	require.NoError(t, err)

	headerValidator, err := blproc.NewHeaderValidator(blproc.ArgsHeaderValidator{Hasher: w.source.Hasher, Marshalizer: marshaller,
		EnableEpochsHandler: coreComponents.EnableEpochsHandler()})
	require.NoError(t, err)
	startHeaders := map[uint32]data.HeaderHandler{core.MetachainShardId: &block.MetaBlock{}}
	for shard := uint32(0); shard < w.shards.NumberOfShards(); shard++ {
		startHeaders[shard] = &block.Header{ShardID: shard}
	}
	tracker := processMock.NewBlockTrackerMock(w.shards, startHeaders)
	headersForBlock, err := headerForBlock.NewHeadersForBlock(headerForBlock.ArgHeadersForBlock{DataPool: pools,
		RequestHandler: &testscommon.RequestHandlerStub{}, EnableEpochsHandler: coreComponents.EnableEpochsHandler(), ShardCoordinator: w.shards,
		BlockTracker: tracker, TxCoordinator: &testscommon.TransactionCoordinatorMock{}, RoundHandler: coreComponents.RoundHandler(),
		ProcessConfigsHandler: testscommon.GetProcessConfigsHandlerWithExtraDelayForRequestBlockInfo(100 * time.Millisecond)})
	require.NoError(t, err)
	selection, err := blproc.NewMiniBlocksSelectionSession(core.MetachainShardId, marshaller, w.source.Hasher)
	require.NoError(t, err)
	results, err := executionTrack.NewExecutionResultsTracker(disabled.NewDisabledStateAccessesCollector())
	require.NoError(t, err)
	if len(publication) == 0 {
		require.NoError(t, results.SetLastNotarizedResult(&block.ExecutionResult{}))
	} else {
		require.NoError(t, results.SetLastNotarizedResult(chain.GetLastExecutionResult()))
		publication[0].tracker = results
	}
	manager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{
		BlocksCache: headersCache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{}), ExecutionResultsTracker: results, BlockChain: chain,
		Headers: pools.Headers(), PostProcessTransactions: pools.PostProcessTransactions(), ExecutedMiniBlocks: pools.ExecutedMiniBlocks(),
		StorageService: dataComponents.StorageService(), Marshaller: marshaller, ShardCoordinator: w.shards,
	})
	require.NoError(t, err)
	verifier, err := blproc.NewExecutionResultsVerifier(chain, manager)
	require.NoError(t, err)
	if len(publication) != 0 {
		publication[0].verifier = verifier
	}
	inclusion, err := estimator.NewExecutionResultInclusionEstimator(config.ExecutionResultInclusionEstimatorConfig{SafetyMargin: 110, MaxResultsPerBlock: 20},
		coreComponents.RoundHandler(), &testscommon.ExecResSizeComputationStub{})
	require.NoError(t, err)
	missing, err := missingData.NewMissingDataResolver(missingData.ResolverArgs{HeadersPool: pools.Headers(), ProofsPool: pools.Proofs(),
		RequestHandler: &testscommon.RequestHandlerStub{}, BlockDataRequester: proposalRequester, EnableEpochsHandler: coreComponents.EnableEpochsHandler()})
	require.NoError(t, err)
	shardInfo, err := blproc.NewShardInfoCreateData(blproc.ShardInfoCreateDataArgs{EnableEpochsHandler: coreComponents.EnableEpochsHandler(),
		HeadersPool: pools.Headers(), ProofsPool: pools.Proofs(), PendingMiniBlocksHandler: &processMock.PendingMiniBlocksHandlerStub{},
		BlockTracker: tracker, Storage: dataComponents.StorageService(), Marshaller: marshaller})
	require.NoError(t, err)

	vms := containers.NewVirtualMachinesContainer()
	require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, w.node.system))
	arguments := blproc.ArgMetaProcessor{
		ArgBaseProcessor: blproc.ArgBaseProcessor{
			CoreComponents: coreComponents, DataComponents: dataComponents, BootstrapComponents: bootstrap, StatusComponents: status,
			StatusCoreComponents: &testFactory.StatusCoreComponentsStub{AppStatusHandlerField: &statusHandlerMock.AppStatusHandlerStub{}},
			AccountsDB:           map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: w.node.user, state.PeerAccountsState: w.node.peer},
			AccountsProposal:     w.node.user, ForkDetector: &processMock.ForkDetectorMock{}, NodesCoordinator: shardingMocks.NewNodesCoordinatorMock(),
			FeeHandler: blockFees, RequestHandler: &testscommon.RequestHandlerStub{},
			BlockChainHook: w.node.hook, TxCoordinator: txCoordinator, EpochStartTrigger: &processMock.EpochStartTriggerStub{},
			HeaderValidator: headerValidator, GasHandler: &processMock.GasHandlerMock{},
			BootStorer:   &processMock.BoostrapStorerMock{PutCalled: func(int64, bootstrapStorage.BootstrapData) error { return nil }},
			BlockTracker: tracker, MiniBlockTracker: &testscommon.MiniBlockTrackerStub{}, BlockSizeThrottler: &processMock.BlockSizeThrottlerStub{},
			HistoryRepository: &dblookupext.HistoryRepositoryStub{}, ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{}, ReceiptsRepository: &testscommon.ReceiptsRepositoryStub{},
			OutportDataProvider: &outport.OutportDataProviderStub{}, BlockProcessingCutoffHandler: &testscommon.BlockProcessingCutoffStub{},
			ManagedPeersHolder: &testscommon.ManagedPeersHolderStub{}, SentSignaturesTracker: &testscommon.SentSignatureTrackerStub{},
			StateAccessesCollector: disabled.NewDisabledStateAccessesCollector(), HeadersForBlock: headersForBlock,
			MiniBlocksSelectionSession: selection, ExecutionResultsVerifier: verifier, MissingDataResolver: missing,
			ExecutionResultsInclusionEstimator: inclusion, GasComputation: gasComputation, ExecutionManager: manager,
			TxExecutionOrderHandler: &commonMocks.TxExecutionOrderHandlerStub{}, AOTSelector: aotSelection.NewDisabledAOTSelector(),
			VmContainer: vms, DRWAClassification: drwaClassificationHandlerOf(w.node.owner), DRWAFinalityImport: w.owners,
		},
		SCToProtocol: &processMock.SCToProtocolStub{}, PendingMiniBlocksHandler: &processMock.PendingMiniBlocksHandlerStub{},
		EpochStartDataCreator: &processMock.EpochStartDataCreatorStub{}, EpochEconomics: &processMock.EpochEconomicsStub{},
		EpochRewardsCreator: &testscommon.RewardsCreatorStub{}, EpochValidatorInfoCreator: &testscommon.EpochValidatorInfoCreatorStub{},
		ValidatorStatisticsProcessor: &testscommon.ValidatorStatisticsProcessorStub{
			RootHashCalled: func() ([]byte, error) { return c.w.node.peer.RootHash() },
		},
		EpochSystemSCProcessor: &testscommon.EpochStartSystemSCStub{}, ShardInfoCreator: shardInfo,
	}
	if len(publication) != 0 {
		if publication[0].readActualPeerRoot {
			// The ordinary empty peer state is not mutated. Return its actual
			// root in every result so the next native block can read it.
			arguments.ValidatorStatisticsProcessor.(*testscommon.ValidatorStatisticsProcessorStub).UpdatePeerStateV3Called = func(data.MetaHeaderHandler, data.MetaExecutionResultHandler) ([]byte, error) {
				publication[0].peerExecutionCalls.Add(1)
				return w.node.peer.RootHash()
			}
		}
		repo, e := receipts.NewReceiptsRepository(receipts.ArgsNewReceiptsRepository{Marshaller: marshaller, Hasher: w.source.Hasher, Store: service})
		require.NoError(t, e)
		arguments.ReceiptsRepository = repo
	}
	processor, err := blproc.NewMetaProcessor(arguments)
	require.NoError(t, err)
	return processor
}

func qualF6DataPool() *dataMock.PoolsHolderStub {
	transactions, unsigned := testscommon.NewShardedDataCacheNotifierMock(), testscommon.NewShardedDataCacheNotifierMock()
	rewards, validators := testscommon.NewShardedDataCacheNotifierMock(), testscommon.NewShardedDataCacheNotifierMock()
	metaBlocks, miniBlocks := cache.NewCacherStub(), cache.NewCacherStub()
	headers, proofs := &processMock.HeadersCacherStub{}, proofscache.NewProofsPool(3, 100)
	executed, postProcess, directSent := cache.NewCacherStub(), cache.NewCacherStub(), cache.NewCacherStub()
	return &dataMock.PoolsHolderStub{
		TransactionsCalled:            func() dataRetriever.ShardedDataCacherNotifier { return transactions },
		UnsignedTransactionsCalled:    func() dataRetriever.ShardedDataCacherNotifier { return unsigned },
		RewardTransactionsCalled:      func() dataRetriever.ShardedDataCacherNotifier { return rewards },
		ValidatorsInfoCalled:          func() dataRetriever.ShardedDataCacherNotifier { return validators },
		MetaBlocksCalled:              func() storage.Cacher { return metaBlocks },
		MiniBlocksCalled:              func() storage.Cacher { return miniBlocks },
		HeadersCalled:                 func() dataRetriever.HeadersPool { return headers },
		ProofsCalled:                  func() dataRetriever.ProofsPool { return proofs },
		ExecutedMiniBlocksCalled:      func() storage.Cacher { return executed },
		PostProcessTransactionsCalled: func() storage.Cacher { return postProcess },
		DirectSentTransactionsCalled:  func() storage.Cacher { return directSent },
	}
}

// sendIntent executes the issuer's bootstrap intent in its own block, with
// exactly the a3 intent price as the gas the call gets.
func (c *qualF6Chain) sendIntent() {
	c.t.Helper()
	r := c.r
	tx, hash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(0), c.move+104173600, r.intentCall())
	r.nonce++
	header, headerHash := c.next()
	require.NoError(c.t, c.execute(header, headerHash, c.pool(r.issuer, tx, hash, receipt)))
	for _, line := range c.w.outcome() {
		require.False(c.t, strings.HasPrefix(line, "signalError|"), "the intent is accepted: %q", line)
	}
	require.Equal(c.t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value("DRWA@registration@intent@"+string(r.intentID)))
}

// register puts the issuer's registration, with the given gas limit and
// the native issuing cost as its value, in the next block and executes it.
func (c *qualF6Chain) register(gasLimit uint64) (*block.MetaBlockV3, []byte, *block.MiniBlock, error) {
	c.t.Helper()
	r := c.r
	tx, hash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(1000), gasLimit, r.registrationCall())
	r.nonce++
	header, headerHash := c.next()
	miniBlock := c.pool(r.issuer, tx, hash, receipt)
	return header, headerHash, miniBlock, c.execute(header, headerHash, miniBlock)
}

// ordinaryIssue puts an ordinary fungible ESDT issue by a fresh account of an
// execution shard in the next block and executes it.
func (c *qualF6Chain) ordinaryIssue(ticker string) error {
	c.t.Helper()
	key, sender := qualSP238Key(c.t, c.w)
	call := "issue@" + hex.EncodeToString([]byte("Ordinary")) + "@" + hex.EncodeToString([]byte(ticker)) + "@" +
		hex.EncodeToString(big.NewInt(1000).Bytes()) + "@" + hex.EncodeToString([]byte{2})
	tx, hash, receipt := c.original(key, sender, 0, big.NewInt(1000), c.move+qualF6LiveESDTGas, call)
	header, headerHash := c.next()
	return c.execute(header, headerHash, c.pool(sender, tx, hash, receipt))
}

func (c *qualF6Chain) executionError() error {
	return c.w.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError()
}

// esdtRecord reads a token record from the ESDT contract's committed account.
func (c *qualF6Chain) esdtRecord(token string) []byte {
	account, err := c.w.node.user.LoadAccount(core.ESDTSCAddress)
	require.NoError(c.t, err)
	value, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(token))
	require.NoError(c.t, err)
	return value
}

// THE LIVE TRIGGER: the gas the call gets covers the native creation and the
// carriers, not the native burn-for-all removal.
//
// Measured on base 4b6c4d8b4e (this test kept, the endpoint file of the base):
// ProcessBlockProposal returned "DRWA execution context unavailable: invalid
// DRWA native creation: native burn normalization not enough gas" - the live
// error - and the revert and retry of the same block returned it again. On
// the corrected endpoint, asserted:
// the block executes; the registration is an ordinary failed transaction with
// the endpoint's exact message; no DRWA write and no change of the committed
// metachain state; the issuer's value comes back in the failure result,
// which returns no gas (upstream createSCRsWhenError: the whole limit is
// consumed); the System VM retains no execution failure; and the next block,
// carrying an ordinary ESDT issue, executes and creates that token.
func TestQualF6RegistrationAtTheLiveTriggerIsAnOrdinaryFailedTransactionInItsBlock(t *testing.T) {
	c := qualF6NewChain(t)
	c.sendIntent()
	r := c.r
	intentKey := "DRWA@registration@intent@" + string(r.intentID)
	before := c.root

	gasLimit := c.move + qualF6LiveESDTGas + c.carriers
	t.Logf("F6_BLOCK_PROOF live-trigger gas limit %d = move %d + ESDTIssue %d + carriers %d (ESDTOperations %d not funded)",
		gasLimit, c.move, qualF6LiveESDTGas, c.carriers, qualF6LiveESDTGas)
	header, headerHash, miniBlock, err := c.register(gasLimit)
	seen := c.w.outcome()
	t.Logf("F6_BLOCK_PROOF live-trigger block nonce %d: error %v; retained %v; outcome %q", header.Nonce, err, c.executionError(), seen)
	if err != nil {
		// What a metachain node does next: the async executor reverts and
		// retries the same block (headersExecutor.handleProcessError).
		require.NoError(t, c.blocks.RevertBlockProposalState())
		_, retry := c.blocks.ProcessBlockProposal(header, headerHash, &block.Body{MiniBlocks: []*block.MiniBlock{miniBlock}})
		t.Logf("F6_BLOCK_PROOF live-trigger retry of block nonce %d: error %v", header.Nonce, retry)
	}
	require.NoError(t, err, "the registration is a transaction of its block, never a processing error")
	require.NoError(t, c.executionError(), "no retained execution failure")

	const message = "invalid DRWA native creation: not enough gas"
	signalled, returned := 0, 0
	for _, line := range seen {
		if strings.HasPrefix(line, "signalError|") {
			signalled++
			require.True(t, strings.HasSuffix(line, "|"+message), "%q", line)
		}
		if strings.HasPrefix(line, "result|") {
			returned++
			require.Equal(t, "result|1000|"+message+"|@"+hex.EncodeToString([]byte(vmcommon.UserError.String())), line,
				"the value comes back with the endpoint's message")
		}
		require.False(t, strings.HasPrefix(line, "upgradeProperties|"), "no token is created: %q", line)
	}
	require.Equal(t, 1, signalled, "%q", seen)
	require.Equal(t, 1, returned, "%q", seen)
	require.Equal(t, before, c.root, "the block changed nothing of the committed metachain state")
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value(intentKey), "the intent stays OPEN")
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"), "no member")

	require.NoError(t, c.ordinaryIssue("ORDN"), "the next block, with an ordinary ESDT issue, executes")
	seen = c.w.outcome()
	t.Logf("F6_BLOCK_PROOF next block nonce %d outcome %q", c.nonce, seen)
	token := ""
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
		if strings.HasPrefix(line, "issue|") {
			token = strings.Split(line, "|")[1]
		}
	}
	require.Regexp(t, "^ORDN-[0-9a-f]{6}$", token, "%q", seen)
	require.NotEmpty(t, c.esdtRecord(token), "the ordinary token is created")
	require.NoError(t, c.executionError())
}

// THE EXACT BOUNDARY AT BLOCK LEVEL: the call gets exactly the native issue,
// the native burn-for-all removal and the carriers' quote - the registration
// succeeds, the burn-for-all role is removed, the block executes; one gas
// unit less - the ordinary denial, the block executes, nothing is written.
// Measured with the endpoint file of 4b6c4d8b4e: exactly enough succeeded;
// one unit less failed its block with "DRWA execution context unavailable:
// insufficient gas for DRWA carrier funding" (the burn removal paid, the
// carriers' funding refused inside the journal).
func TestQualF6RegistrationGasBoundaryInItsBlock(t *testing.T) {
	exact := func(c *qualF6Chain) uint64 { return c.move + qualF6LiveESDTGas + qualF6LiveESDTGas + c.carriers }

	t.Run("exactly enough", func(t *testing.T) {
		c := qualF6NewChain(t)
		c.sendIntent()
		r := c.r
		header, _, _, err := c.register(exact(c))
		seen := c.w.outcome()
		t.Logf("F6_BLOCK_PROOF exact gas %d block nonce %d: error %v; retained %v; outcome %q", exact(c), header.Nonce, err, c.executionError(), seen)
		require.NoError(t, err)
		require.NoError(t, c.executionError())
		token := ""
		for _, line := range seen {
			require.False(t, strings.HasPrefix(line, "signalError|"), "the registration is accepted: %q", line)
			if strings.HasPrefix(line, "upgradeProperties|") {
				token = strings.Split(line, "|")[1]
			}
		}
		require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", token, "%q", seen)
		require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"), "one member")
		require.Equal(t, drwaBuilders.Frame(r.body, []byte("CONSUMED"), []byte(token)), r.value("DRWA@registration@intent@"+string(r.intentID)))
		record := &systemSmartContracts.ESDTDataV2{}
		require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, c.esdtRecord(token)))
		for _, roles := range record.SpecialRoles {
			for _, role := range roles.Roles {
				require.NotEqual(t, []byte(vmcommon.ESDTRoleBurnForAll), role, "the burn-for-all role is removed")
			}
		}
		_, withheld, err := c.w.owners.DRWARegistrationEffects().Withheld([]byte(token))
		require.NoError(t, err)
		names := map[string]int{}
		for _, effect := range withheld {
			names[strings.Split(string(effect.Transfer.Data), "@")[0]]++
		}
		require.Equal(t, map[string]int{"ESDTSetBurnRoleForAll": 3, "ESDTSetTokenType": 3, "ESDTUnSetBurnRoleForAll": 3}, names)
	})

	t.Run("one unit less", func(t *testing.T) {
		c := qualF6NewChain(t)
		c.sendIntent()
		r := c.r
		before := c.root
		header, _, _, err := c.register(exact(c) - 1)
		seen := c.w.outcome()
		t.Logf("F6_BLOCK_PROOF exact-1 gas %d block nonce %d: error %v; retained %v; outcome %q", exact(c)-1, header.Nonce, err, c.executionError(), seen)
		require.NoError(t, err)
		require.NoError(t, c.executionError())
		const message = "invalid DRWA native creation: not enough gas"
		require.Equal(t, []string{"signalError", "result|1000|" + message + "|@" + hex.EncodeToString([]byte(vmcommon.UserError.String()))},
			[]string{strings.Split(seen[0], "|")[0], seen[1]}, "%q", seen)
		require.Len(t, seen, 2)
		require.True(t, strings.HasSuffix(seen[0], "|"+message))
		require.Equal(t, before, c.root, "nothing written")
		require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value("DRWA@registration@intent@"+string(r.intentID)))
		require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	})
}

// rebuild replaces the creation's name, ticker and decimals in the world's
// creation body and intent, exactly as qualSP238RegisteringOn builds them.
func (c *qualF6Chain) rebuild(name, ticker []byte, decimals uint32) {
	r := c.r
	profile := drwaBuilders.CreationProfile(r.domain, drwa.ReservedManagerAddress(), []byte(core.FungibleESDT), [10]byte{1: 1})
	r.creation = drwaBuilders.CreationBody([]byte(core.FungibleESDT), r.hash(profile), name, ticker, decimals)
	r.intent.NameCommitment = r.hash(drwaBuilders.Frame([]byte("DRWA/CREATION_NAME/v1"), name))
	r.intent.TickerCommitment = r.hash(drwaBuilders.Frame([]byte("DRWA/CREATION_TICKER/v1"), ticker))
	r.intent.PropertyCommitment = drwaBuilders.CreationProperties(r.hash, r.hash(profile), decimals)
	r.body = r.intent.Body()
	r.digest = drwaBuilders.IntentDigest(r.hash, r.body)
	r.intentID = drwaBuilders.IntentID(r.hash, r.domain, r.issuer, qualSP238Programme, r.intent.Nonce, r.digest)
}

// The native creation's refusals of the creation's own arguments, in a
// fully funded registration whose intent the node accepted. Measured with
// the endpoint file of 123d334fa2 and of 4b6c4d8b4e: each case failed its
// block with vm.ErrDRWAExecution ("DRWA execution context unavailable: token
// name is not human readable", "...: invalid DRWA native creation", "...:
// token identifier could not be created"). Asserted: an ordinary failed transaction with the exact
// message, nothing written, no retained failure, and the next block with an
// ordinary ESDT issue executes. The EGLD case runs with the native flag on,
// as the live package has it (EGLDInMultiTransferEnableEpoch = 1).
func TestQualF6RegistrationCreationArgumentRefusalsInTheirBlock(t *testing.T) {
	for _, a := range []struct {
		label, name, ticker string
		decimals            uint32
		egld                bool
		message             string
	}{
		{"name not human readable", "Token Name", "TOKEN", 6, false, "invalid DRWA native creation: token name is not human readable"},
		{"decimals above the native bound", "TokenName", "TOKEN", 19, false, "invalid DRWA native creation: invalid number of decimals"},
		{"EGLD ticker under the native flag", "TokenName", "EGLD", 6, true, "invalid DRWA native creation: token identifier could not be created"},
	} {
		t.Run(a.label, func(t *testing.T) {
			c := qualF6NewChain(t)
			if a.egld {
				flags, ok := c.w.node.pcf.coreData.EnableEpochsHandler().(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
				require.True(t, ok)
				flags.AddActiveFlags(common.EGLDInESDTMultiTransferFlag)
			}
			c.rebuild([]byte(a.name), []byte(a.ticker), a.decimals)
			c.sendIntent()
			r := c.r
			before := c.root
			header, _, _, err := c.register(c.move + 2*qualF6LiveESDTGas + c.carriers)
			seen := c.w.outcome()
			t.Logf("F6_BLOCK_PROOF %s block nonce %d: error %v; retained %v; outcome %q", a.label, header.Nonce, err, c.executionError(), seen)
			require.NoError(t, err, "the registration is a transaction of its block")
			require.NoError(t, c.executionError())
			require.Len(t, seen, 2, "%q", seen)
			require.True(t, strings.HasPrefix(seen[0], "signalError|") && strings.HasSuffix(seen[0], "|"+a.message), "%q", seen[0])
			require.Equal(t, "result|1000|"+a.message+"|@"+hex.EncodeToString([]byte(vmcommon.UserError.String())), seen[1])
			require.Equal(t, before, c.root, "nothing written")
			require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value("DRWA@registration@intent@"+string(r.intentID)))
			require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
			require.NoError(t, c.ordinaryIssue("ORDN"), "the next block executes")
			require.NoError(t, c.executionError())
		})
	}
}
