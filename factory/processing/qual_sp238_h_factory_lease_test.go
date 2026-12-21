package processing

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519SingleSig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualSP238HLease is a metachain node built by the production factory with a
// COMPLETE native validation source (the test metachain nodes of this package
// are given an inert one), and around its system VM the smart-contract
// processor, the metachain transaction processor, the pool with the receipt
// source and the transaction preprocessor.
type qualSP238HLease struct {
	t      *testing.T
	node   *qualSP225Node
	owners *drwaMetaFinalityImport
	source *nativeValidation.NativeValidationSource
	keyGen crypto.KeyGenerator
	pre    process.PreProcessor
	pool   interface {
		AddData([]byte, interface{}, int, string)
		AddDataWithNativeValidationReceipt([]byte, interface{}, int, string, *nativeValidation.NativeValidationReceipt)
	}
	shards sharding.Coordinator
	// contracts is the smart-contract processor the world's transactions run
	// through, kept so that its version can be asserted.
	contracts process.SmartContractProcessorFacade
	results   []data.TransactionHandler
	logs      []string
	fees      map[string]*big.Int
	refundGas map[string]uint64
	// Optional lossless observation of native callback order for ordinary equivalence.
	nativeObserver func(string, []byte, interface{})
	// Optional readback at each native transaction return, before the next
	// transaction or the block commit. The real processor still owns execution.
	transactionBefore   func(*transaction.Transaction)
	transactionReadback func(*transaction.Transaction)
	transactionResult   func(vmcommon.ReturnCode, error)
}

// qualSP238HTransactionReadback preserves the real metachain processor and
// its native dispatch contract, adding only an optional test observation.
type qualSP238HTransactionReadback struct {
	process.TransactionProcessor
	native interface {
		ProcessTransactionWithDRWA(*transaction.Transaction, *nativeValidation.NativeValidationReceipt) (vmcommon.ReturnCode, error)
	}
	lease *qualSP238HLease
}

func (p *qualSP238HTransactionReadback) ProcessTransaction(tx *transaction.Transaction) (vmcommon.ReturnCode, error) {
	if read := p.lease.transactionBefore; read != nil {
		read(tx)
	}
	result, err := p.TransactionProcessor.ProcessTransaction(tx)
	if read := p.lease.transactionReadback; read != nil {
		read(tx)
	}
	return result, err
}

func (p *qualSP238HTransactionReadback) ProcessTransactionWithDRWA(tx *transaction.Transaction, receipt *nativeValidation.NativeValidationReceipt) (vmcommon.ReturnCode, error) {
	if read := p.lease.transactionBefore; read != nil {
		read(tx)
	}
	result, err := p.native.ProcessTransactionWithDRWA(tx, receipt)
	if observe := p.lease.transactionResult; observe != nil {
		observe(result, err)
	}
	if read := p.lease.transactionReadback; read != nil {
		read(tx)
	}
	return result, err
}

// qualSP238HLeaseNew builds the world. The lease route runs through processor
// version 2 constructed by the test world; what the product's own processor
// construction selects at the enforcement epoch is not shown here.
func qualSP238HLeaseNew(t *testing.T, user *state.AccountsDB, configure ...func(pcf *processComponentsFactory)) *qualSP238HLease {
	t.Helper()
	return qualSP238HLeaseNewWithFactory(t, user, nil, configure...)
}

func qualSP238HLeaseNewWithFactory(t *testing.T, user *state.AccountsDB, configureFactory func(*processComponentsFactory), configure ...func(pcf *processComponentsFactory)) *qualSP238HLease {
	t.Helper()
	return qualSP238HLeaseNewWithFeeOwner(t, user, configureFactory, nil, configure...)
}

// The supplied native fee owner is shared with the block writer.
func qualSP238HLeaseNewWithFeeOwner(t *testing.T, user *state.AccountsDB, configureFactory func(*processComponentsFactory), feeOwner process.TransactionFeeHandler, configure ...func(pcf *processComponentsFactory)) *qualSP238HLease {
	t.Helper()
	return qualSP238HLeaseWithIngress(t, user, configureFactory, feeOwner, nil, configure...)
}

func qualSP238HLeaseWithIngress(t *testing.T, user *state.AccountsDB, configureFactory func(*processComponentsFactory),
	feeOwner process.TransactionFeeHandler, ingress func(*drwa.RegistrationIngress) registrationIngressOperations,
	configure ...func(*processComponentsFactory)) *qualSP238HLease {
	t.Helper()
	return qualSP238HLeaseWithIngressHash(t, user, configureFactory, feeOwner, ingress, integrationtests.TestHasher, configure...)
}

func qualSP238HLeaseWithIngressHash(t *testing.T, user *state.AccountsDB, configureFactory func(*processComponentsFactory),
	feeOwner process.TransactionFeeHandler, ingress func(*drwa.RegistrationIngress) registrationIngressOperations,
	routeHasher hashing.Hasher, configure ...func(*processComponentsFactory)) *qualSP238HLease {
	t.Helper()
	w := &qualSP238HLease{t: t, keyGen: signing.NewKeyGenerator(ed25519.NewEd25519()), fees: make(map[string]*big.Int), refundGas: make(map[string]uint64)}
	shards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	w.shards = shards
	fees := &economicsmocks.EconomicsHandlerMock{
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
		},
		ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), gas)
		},
		ComputeGasLimitCalled:         func(data.TransactionWithFeeHandler) uint64 { return 1 },
		MaxGasLimitPerBlockCalled:     func(uint32) uint64 { return 1 << 40 },
		MaxGasLimitPerTxCalled:        func() uint64 { return 1 << 40 },
		MaxGasLimitPerTxInEpochCalled: func(uint32) uint64 { return 1 << 40 },
	}
	converter := testscommon.NewPubkeyConverterMock(32)
	flags := qualSP225Flags()
	// SET: the node's validation source, complete, as
	// processComponents.configureNativeValidationSource builds it from the
	// node's own providers (the helper nodes of this package get an inert one).
	w.source = &nativeValidation.NativeValidationSource{
		ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, SignMarshalizer: &marshal.JsonMarshalizer{},
		Hasher: routeHasher, TxSignHasher: keccak.NewKeccak(), KeyGen: w.keyGen, Signer: &ed25519SingleSig.Ed25519Signer{},
		Converter: converter, VersionChecker: versioning.NewTxVersionChecker(1), Coordinator: shards, FeeHandler: fees,
		VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags, ChainID: "inert-chain",
	}
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, core.MetachainShardId, true, user, peer)
	// The ingress and transaction processor use the same configured native tx ceiling.
	pcf.coreData.(*factoryMock.CoreComponentsMock).EconomicsHandler.(*economicsmocks.EconomicsHandlerMock).MaxGasLimitPerTxInEpochCalled = fees.MaxGasLimitPerTxInEpoch
	// SET: header time in milliseconds from epoch 12, as the header-time tests' nodes.
	qualSP224SupernovaFrom12(pcf)
	pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = routeHasher
	if configureFactory != nil {
		configureFactory(pcf)
	}
	if selected := pcf.drwaInitialProgrammeStartup.Limits; selected.Files > 0 && selected.FileBytes > 0 && selected.Validate() == nil {
		// Complete synthetic mirrors use the pinned native economics schedule;
		// partial H-world controls keep their original one-unit mock.
		move := func(tx data.TransactionWithFeeHandler) uint64 { return 50_000 + uint64(len(tx.GetData()))*1_500 }
		fees.ComputeGasLimitCalled = move
		pcf.coreData.(*factoryMock.CoreComponentsMock).EconomicsHandler.(*economicsmocks.EconomicsHandlerMock).ComputeGasLimitCalled = move
	}
	retained := *w.source
	pcf.drwaNativeValidationSource = &retained
	// SET before the classification owner is constructed: the three budget
	// limits this world's genesis commits and qualSP238HOwners gives the node.
	// The owner takes the node's limits at its construction and compares them
	// with the committed record at its first executed block (owner decision
	// 79, answer 1); on a node the startup record is fixed before either.
	budget := &pcf.drwaInitialProgrammeStartup.Limits
	complete := budget.Files > 0 && budget.FileBytes > 0 && budget.Validate() == nil
	baSelected := budget.Records == 128 && budget.RetainedBytes == 131072 && budget.NewRecordsPerEpoch == 128
	if !complete && !baSelected {
		budget.Records, budget.RetainedBytes, budget.NewRecordsPerEpoch = 100, 1<<20, 50
	}
	enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
	require.NoError(t, err)
	// The metachain's ONE built-in container, as the node builds it
	// (blockProcessorCreator.go, the metachain creator): upstream's built-in
	// functions over the node's accounts, with the DRWA carrier names on a
	// deployment node, given to the VM factory, the transaction type handler
	// and processor V2 alike. With an empty container V2 takes every result
	// to a non-contract address as informative only and forwards none
	// (DEFECTS item 66). SET: the guarded-account handler of the bootstrap
	// components and one crawler / DNS v2 address the container reads (the
	// shared test config carries none it can decode).
	pcf.bootstrapComponents = &qualSP238HLeaseBootstrap{pcf.bootstrapComponents}
	crawler, err := pcf.coreData.AddressPubKeyConverter().Encode(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{crawler}
	pcf.config.BuiltInFunctions.DNSV2Addresses = []string{crawler}
	builtInFactory, err := pcf.createBuiltInFunctionContainer(user, make(map[string]struct{}))
	require.NoError(t, err)
	builtIns := builtInFactory.BuiltInFunctionContainer()
	require.NoError(t, pcf.installDRWAMetachainCarrierNames(builtIns))
	factory, container, owner, err := pcf.createProcessingVMMeta(builtIns,
		builtInFactory.NFTStorageHandler(), builtInFactory.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{}, enabledAt)
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, builtInFactory.SetPayableHandler(hook))
	system, err := container.Get(processFactory.SystemVirtualMachine)
	require.NoError(t, err)
	w.node = &qualSP225Node{pcf: pcf, user: user, peer: peer, factory: factory, system: system, hook: hook, owner: owner}

	pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, installGas: 1000}
	pcf.drwaActivationInputs = &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2, acknowledgeGas: 700}
	// A world may SET further inputs no product code sets, before the
	// factory's installers read them (for example the bootstrap intent's price).
	for _, set := range configure {
		set(pcf)
	}
	w.owners = qualSP238HOwners(t, w.node)
	if ingress == nil {
		require.NoError(t, pcf.installDRWARegistrationIngress(owner))
	} else {
		require.NoError(t, pcf.installDRWARegistrationIngress(owner, ingress))
	}
	require.NoError(t, installDRWARegistrationOwners(owner, w.owners))
	// SET: the price of the programme-authority installation (no product
	// code sets it), so that the factory registers DRWAInstallProgramAuthority.
	require.NoError(t, pcf.installDRWAProgrammeAuthorityInstallation(w.owners))
	require.NoError(t, pcf.installDRWAActivationIngress(owner, w.owners))
	// The setup half's operations and drivers, as blockProcessorCreator
	// installs them after the activation ingress (it needs no further input).
	require.NoError(t, pcf.installDRWASetupOperations(owner, w.owners))
	if qualSP238HBeforeBeginExecution != nil {
		// As blockProcessorCreator.go binds the metachain INITIAL gate
		// after the installers and before native block execution.
		qualSP238HBeforeBeginExecution(w, owner)
	}
	require.NoError(t, owner.BeginExecution())

	vms := containers.NewVirtualMachinesContainer()
	require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, system))
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, hash []byte) error {
		if w.nativeObserver != nil {
			raw := make([][]byte, len(txs))
			for i, result := range txs {
				encoded, e := (&marshal.GogoProtoMarshalizer{}).Marshal(result)
				require.NoError(t, e)
				raw[i] = encoded
			}
			w.nativeObserver("forwarder", hash, raw)
		}
		w.results = append(w.results, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(hash []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		if w.nativeObserver != nil {
			w.nativeObserver("log", hash, entries)
		}
		for _, entry := range entries {
			w.logs = append(w.logs, string(entry.Identifier)+"|"+string(bytes.Join(entry.Topics, []byte{'|'})))
		}
		return nil
	}}
	// The processor carries the account deletion guard the factory gives the
	// metachain's smart-contract processor (blockProcessorCreator.go,
	// nativeDRWAAccountDeletionGuard): processor version 2 consults it after
	// every successful VM output, inside a lease-bound operation too.
	guard := nativeDRWAAccountDeletionGuard(factory)
	require.NotNil(t, guard, "a DRWA deployment's metachain VM factory supplies the guard")
	observeFee := func(cost, dev *big.Int, hash []byte) {
		w.fees[string(hash)] = new(big.Int).Set(cost)
		if w.nativeObserver != nil {
			w.nativeObserver("fee", hash, []*big.Int{cost, dev})
		}
	}
	var feeHandler process.TransactionFeeHandler = &processMock.FeeAccumulatorStub{ProcessTransactionFeeCalled: observeFee}
	if feeOwner != nil {
		feeHandler = &r24SP222ObservedFeeOwner{TransactionFeeHandler: feeOwner, observe: observeFee}
	}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{DRWAAccountDeletionGuard: guard,
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: routeHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
		AccountsDB: user, BlockChainHook: hook, BuiltInFunctions: builtIns,
		PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: feeHandler, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{SetGasRefundedCalled: func(gas uint64, hash []byte) {
			w.refundGas[string(hash)] = gas
			if w.nativeObserver != nil {
				w.nativeObserver("refund", hash, gas)
			}
		}}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	w.contracts = contracts
	transactions, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher: routeHasher, Marshalizer: &marshal.GogoProtoMarshalizer{}, Accounts: user, PubkeyConv: converter, ShardCoordinator: shards,
		ScProcessor: contracts, TxTypeHandler: kinds, EconomicsFee: fees, EnableEpochsHandler: flags,
		GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	pool := dataMock.NewPoolsHolderMock().Transactions()
	require.NoError(t, pool.(interface {
		ConfigureNativeValidationSource(*nativeValidation.NativeValidationSource) error
	}).ConfigureNativeValidationSource(w.source))
	w.pool = pool.(interface {
		AddData([]byte, interface{}, int, string)
		AddDataWithNativeValidationReceipt([]byte, interface{}, int, string, *nativeValidation.NativeValidationReceipt)
	})
	w.pre, err = preprocess.NewTransactionPreprocessor(preprocess.ArgsTransactionPreProcessor{
		BasePreProcessorArgs: preprocess.BasePreProcessorArgs{
			DataPool: pool, Store: &storageMock.ChainStorerStub{}, Hasher: routeHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
			ShardCoordinator: shards, Accounts: user, AccountsProposal: user,
			OnRequestTransaction: func(uint32, [][]byte) {}, GasHandler: &processMock.GasHandlerMock{}, PubkeyConverter: converter,
			BlockSizeComputation: &testscommon.BlockSizeComputationStub{}, BalanceComputation: &testscommon.BalanceComputationStub{},
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{},
			TxExecutionOrderHandler:    &commonMocks.TxExecutionOrderHandlerStub{}, EconomicsFee: fees,
			EnableEpochsHandler: flags, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
			EpochNotifier: &epochNotifier.EpochNotifierStub{}, RoundNotifier: &epochNotifier.RoundNotifierStub{},
		},
		TxProcessor: &qualSP238HTransactionReadback{TransactionProcessor: transactions, native: transactions, lease: w}, BlockTracker: &processMock.BlockTrackerMock{}, BlockType: block.TxBlock, TxTypeHandler: kinds,
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
		TxCacheSelectionConfig: config.TxCacheSelectionConfig{SelectionGasBandwidthIncreasePercent: 400,
			SelectionGasBandwidthIncreaseScheduledPercent: 260, SelectionGasRequested: 10_000_000_000, SelectionMaxNumTxs: 30000,
			SelectionLoopDurationCheckInterval: 10},
		TxVersionCheckerHandler: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	return w
}

// qualSP238HBeforeBeginExecution, when set by a test, runs once in each
// world construction after the installers and before BeginExecution. Nil in
// every other test: the world is unchanged.
var qualSP238HBeforeBeginExecution func(w *qualSP238HLease, classification *drwa.MetaClassification)

// qualSP238HLeaseBootstrap adds the guarded-account handler the built-in
// container reads to the test factory's bootstrap components (a synthetic
// collaborator, as Lane T's qualLanetP43Bootstrap supplies it).
type qualSP238HLeaseBootstrap struct {
	factory.BootstrapComponentsHolder
}

func (b *qualSP238HLeaseBootstrap) GuardedAccountHandler() process.GuardedAccountHandler {
	return &guardianMocks.GuardedAccountHandlerStub{}
}

// original signs a call to the ESDT system contract with a fresh key and has
// the real intercepted transaction of the node's validation source check it:
// the transaction as intercepted, its hash, its receipt and the sender's shard.
func (w *qualSP238HLease) original(key crypto.PrivateKey, sender []byte, nonce uint64, call string) (*transaction.Transaction, []byte, *nativeValidation.NativeValidationReceipt) {
	return w.originalWithValue(key, sender, nonce, big.NewInt(0), call)
}

// originalWithValue is original for a call that carries a value (a
// registration carries the native issuing cost).
func (w *qualSP238HLease) originalWithValue(key crypto.PrivateKey, sender []byte, nonce uint64, value *big.Int, call string) (*transaction.Transaction, []byte, *nativeValidation.NativeValidationReceipt) {
	t, s := w.t, w.source
	t.Helper()
	tx := &transaction.Transaction{Nonce: nonce, SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: value,
		GasPrice: 1, GasLimit: 60_000_000, Data: []byte(call), ChainID: []byte(s.ChainID), Version: 1}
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

func (w *qualSP238HLease) process(mb *block.MiniBlock) (int, error) {
	_, last, _, err := w.pre.ProcessMiniBlock(mb, func() bool { return true }, func() bool { return false }, false, false, -1,
		&testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{})
	return last, err
}

func (w *qualSP238HLease) outcome() []string {
	seen := append([]string{}, w.logs...)
	for _, result := range w.results {
		if scr, ok := result.(*smartContractResult.SmartContractResult); ok {
			seen = append(seen, "result|"+scr.Value.String()+"|"+string(scr.ReturnMessage)+"|"+string(scr.Data))
		}
	}
	w.logs, w.results = nil, nil
	return seen
}

// The first positive lease run on a metachain node as the FACTORY wires it
// (SP2-38). A signed original naming the activation entry is checked by the
// real intercepted transaction of the node's validation source; pooled WITH
// the receipt that check produced, it travels the product's own route — the
// pool keeps the receipt (dataRetriever/txpool/shardedTxPool.go L71 ff.), the
// preprocessor fetches it for the pooled object (process/block/preprocess/
// transactions.go L2082-2093), the metachain transaction processor opens the
// lease, and the classification owner the factory bound to the node's system
// VM, header time and validation source (drwaClassification.go L106-131)
// admits it — and it reaches the activation entry, which answers for a token
// that is not registered with its ordinary denial: the transaction is
// processed, the miniblock goes on, the sender gets the error.
//
// The same original pooled WITHOUT its receipt does not reach the entry. What
// the node does then is DEFECTS item 25, held for the owner's decision: it is
// logged here, not pinned.
func TestQualSP238LeaseBoundOriginalThroughTheFactoryWiredMetachain(t *testing.T) {
	// A genesis with the budget limits qualSP238HOwners starts its node with (Lane E, SP2-29 item 7 A).
	w := qualSP238HLeaseNew(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50))
	// The world's transactions run through processor version 2, constructed
	// directly by the world (no product code chooses the version here).
	require.Equal(t, "*processorV2.scProcessor", fmt.Sprintf("%T", w.contracts))
	// SET: the metachain block in execution, opened on the import owner and
	// installed in the hook as the block processor does; an epoch and round
	// in which the node enforces DRWA.
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: 1234567, ChainID: []byte("inert-chain")}
	raw, err := w.source.ProtoMarshalizer.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	_, _, err = qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)

	key, pub := w.keyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	shard := w.shards.ComputeId(sender)
	require.NotEqual(t, core.MetachainShardId, shard)
	call := vm.DRWAActivationFunction + "@" + hex.EncodeToString([]byte("FRESH-abcdef")) + "@01@02"
	route := process.ShardCacherIdentifier(shard, core.MetachainShardId)
	send := func(nonce uint64, withReceipt bool) (int, error, []string) {
		tx, hash, receipt := w.original(key, sender, nonce, call)
		require.True(t, nativeValidation.RequiresDRWANativeValidationReceipt(tx))
		require.NotNil(t, receipt, "the interceptor's check of the signed original gives a receipt")
		encoded, marshalErr := w.source.ProtoMarshalizer.Marshal(tx)
		require.NoError(t, marshalErr)
		if withReceipt {
			w.pool.AddDataWithNativeValidationReceipt(hash, tx, len(encoded), route, receipt)
		} else {
			w.pool.AddData(hash, tx, len(encoded), route)
		}
		last, processErr := w.process(&block.MiniBlock{SenderShardID: shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{hash}})
		return last, processErr, w.outcome()
	}

	last, err, seen := send(0, true)
	require.NoError(t, err)
	require.Equal(t, 0, last, "the transaction is processed")
	require.Len(t, seen, 1)
	require.True(t, strings.HasPrefix(seen[0], "signalError|") && strings.HasSuffix(seen[0], "|DRWA operation refused"),
		"the activation entry's ordinary denial reaches the sender: %q", seen[0])
	require.NoError(t, w.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())

	// The same original pooled WITHOUT its receipt. Lane H asserted here that
	// the entry was not reached (DEFECTS item 25, then held). With
	// construction C (owner decision 80, conditional) the lease
	// authenticates the original itself at execution: the entry is reached
	// and gives the same ordinary denial. Moved by Lane E in the commit of
	// the lease's consumer.
	last, err, seen = send(1, false)
	require.NoError(t, err)
	require.Equal(t, 0, last, "the transaction is processed without its receipt")
	require.Len(t, seen, 1)
	require.True(t, strings.HasPrefix(seen[0], "signalError|") && strings.HasSuffix(seen[0], "|DRWA operation refused"),
		"the activation entry's ordinary denial, without the receipt as with it: %q", seen[0])
}
