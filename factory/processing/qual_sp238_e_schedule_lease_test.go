package processing

import (
	"bytes"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/keccak"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	ed25519SingleSig "github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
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
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/txcache"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Lane H's factory lease world (qualSP238HLeaseNew,
// qual_sp238_h_factory_lease_test.go) and its owners helper (qualSP238HOwners,
// qual_sp238_h_all_factory_built_test.go), copied with the carrier schedule as
// a parameter, so that a world can be built under a given price (DEFECTS 76,
// 78). Lane H's files are untouched; the copies differ from them only in the
// schedule.

func qualSP238ELeaseWithSchedule(t *testing.T, user *state.AccountsDB, schedule map[string]map[string]uint64, configure ...func(pcf *processComponentsFactory)) *qualSP238HLease {
	t.Helper()
	w := &qualSP238HLease{t: t, keyGen: signing.NewKeyGenerator(ed25519.NewEd25519())}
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
		ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 1 },
		MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 1 << 40 },
		MaxGasLimitPerTxCalled:    func() uint64 { return 1 << 40 },
	}
	converter := testscommon.NewPubkeyConverterMock(32)
	flags := qualSP225Flags()
	// SET: the node's validation source, complete, as
	// processComponents.configureNativeValidationSource builds it from the
	// node's own providers (the helper nodes of this package get an inert one).
	w.source = &nativeValidation.NativeValidationSource{
		ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, SignMarshalizer: &marshal.JsonMarshalizer{},
		Hasher: integrationtests.TestHasher, TxSignHasher: keccak.NewKeccak(), KeyGen: w.keyGen, Signer: &ed25519SingleSig.Ed25519Signer{},
		Converter: converter, VersionChecker: versioning.NewTxVersionChecker(1), Coordinator: shards, FeeHandler: fees,
		VerifiedTransactions: &testscommon.WhiteListHandlerStub{}, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags, ChainID: "inert-chain",
	}
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, core.MetachainShardId, true, user, peer)
	// SET: header time in milliseconds from epoch 12, as the header-time tests' nodes.
	qualSP224SupernovaFrom12(pcf)
	pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = integrationtests.TestHasher
	qualSP238HClassifiedR1(t)(pcf)
	retained := *w.source
	pcf.drwaNativeValidationSource = &retained
	// SET before the classification owner is constructed: the three budget
	// limits this world's genesis commits and qualSP238HOwners gives the node.
	// The owner takes the node's limits at its construction and compares them
	// with the committed record at its first executed block (owner decision
	// 79, answer 1); on a node the startup record is fixed before either.
	budget := &pcf.drwaInitialProgrammeStartup.Limits
	budget.Records, budget.RetainedBytes, budget.NewRecordsPerEpoch = 100, 1<<20, 50
	enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
	require.NoError(t, err)
	factory, container, owner, err := pcf.createProcessingVMMeta(vmBuiltins.NewBuiltInFunctionContainer(),
		&testscommon.SimpleNFTStorageHandlerStub{}, &testscommon.ESDTGlobalSettingsHandlerStub{}, &testscommon.EpochStartTriggerStub{}, enabledAt)
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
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
	w.owners = qualSP238EOwnersWithSchedule(t, w.node, schedule)
	require.NoError(t, pcf.installDRWARegistrationIngress(owner))
	require.NoError(t, installDRWARegistrationOwners(owner, w.owners))
	// SET: the price of the programme-authority installation (no product
	// code sets it), so that the factory registers DRWAInstallProgramAuthority.
	require.NoError(t, pcf.installDRWAProgrammeAuthorityInstallation(w.owners))
	require.NoError(t, pcf.installDRWAActivationIngress(owner, w.owners))
	// The setup half's operations and drivers, as blockProcessorCreator
	// installs them after the activation ingress (it needs no further input).
	require.NoError(t, pcf.installDRWASetupOperations(owner, w.owners))
	require.NoError(t, owner.BeginExecution())

	vms := containers.NewVirtualMachinesContainer()
	require.NoError(t, vms.Add(processFactory.SystemVirtualMachine, system))
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: vmBuiltins.NewBuiltInFunctionContainer(),
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
		w.results = append(w.results, txs...)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		for _, entry := range entries {
			w.logs = append(w.logs, string(entry.Identifier)+"|"+string(bytes.Join(entry.Topics, []byte{'|'})))
		}
		return nil
	}}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: vms, ArgsParser: smartContract.NewArgumentParser(), Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
		AccountsDB: user, BlockChainHook: hook, BuiltInFunctions: vmBuiltins.NewBuiltInFunctionContainer(),
		PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: &testscommon.GasHandlerStub{}, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	w.contracts = contracts
	transactions, err := nativeValidation.NewMetaTxProcessor(nativeValidation.ArgsNewMetaTxProcessor{
		Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{}, Accounts: user, PubkeyConv: converter, ShardCoordinator: shards,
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
			DataPool: pool, Store: &storageMock.ChainStorerStub{}, Hasher: integrationtests.TestHasher, Marshalizer: &marshal.GogoProtoMarshalizer{},
			ShardCoordinator: shards, Accounts: user, AccountsProposal: user,
			OnRequestTransaction: func(uint32, [][]byte) {}, GasHandler: &processMock.GasHandlerMock{}, PubkeyConverter: converter,
			BlockSizeComputation: &testscommon.BlockSizeComputationStub{}, BalanceComputation: &testscommon.BalanceComputationStub{},
			ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{},
			TxExecutionOrderHandler:    &commonMocks.TxExecutionOrderHandlerStub{}, EconomicsFee: fees,
			EnableEpochsHandler: flags, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
			EpochNotifier: &epochNotifier.EpochNotifierStub{}, RoundNotifier: &epochNotifier.RoundNotifierStub{},
		},
		TxProcessor: transactions, BlockTracker: &processMock.BlockTrackerMock{}, BlockType: block.TxBlock, TxTypeHandler: kinds,
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
		TxCacheSelectionConfig: config.TxCacheSelectionConfig{SelectionGasBandwidthIncreasePercent: 400,
			SelectionGasBandwidthIncreaseScheduledPercent: 260, SelectionGasRequested: 10_000_000_000, SelectionMaxNumTxs: 30000,
			SelectionLoopDurationCheckInterval: 10},
		TxVersionCheckerHandler: &testscommon.TxVersionCheckerStub{},
	})
	require.NoError(t, err)
	return w
}

func qualSP238EOwnersWithSchedule(t *testing.T, node *qualSP225Node, schedule map[string]map[string]uint64) *drwaMetaFinalityImport {
	t.Helper()
	node.pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(schedule)
	// SET: one hasher for the node and its account stores' tries (see the shard helper).
	node.pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = integrationtests.TestHasher
	node.pcf.drwaHeaderProofVerifier = &qualSP238HR1ProofReadiness{HeaderSigVerifierMock: &consensusMock.HeaderSigVerifierMock{}}
	node.pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	// SET: the metachain's coordinator computes the world's supply-origin
	// address to shard 1, as every shard node of the world does (the
	// current-lifecycle reader compares it with the shard the CEB names);
	// every other address stays the mock's default, the node's own shard.
	node.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId,
		ComputeIdCalled: func(address []byte) uint32 {
			if bytes.Equal(address, qualSP238HSupplyOrigin) {
				return 1
			}
			return core.MetachainShardId
		}}}
	startup := *node.pcf.drwaInitialProgrammeStartup
	startup.Limits = config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20,
		NewRecordsPerEpoch: 50, FieldBytes: 2048, RoleBytes: 64, Members: 8,
		AdmissionRole: []byte("admission role of the test"), IndependentRole: []byte("independent role of the test")}
	node.pcf.drwaInitialProgrammeStartup = &startup
	// SET: ONE flag handler for the node - the one the node and its ESDT
	// contract were built with (qualSP225Flags, header time from epoch 12) -
	// with the dynamic-token flag turned on in it; nothing is replaced. (Until
	// 30 November this line REPLACED the components' handler with one that had
	// the dynamic flag only: the contract kept the first handler, with the
	// dynamic flag off, and everything built afterwards read the second, which
	// had no ESDTFlag - two handlers on one node, on which the factory's family
	// support refuses every family. Found by Lane E.)
	// Also on, as on a node of that age: the metadata continuous-cleanup
	// flag, with which the ESDT contract gives a new token the global burn
	// role (esdt.go addBurnRoleAndSendToAllShards) - without it the DRWA
	// creator's burn normalisation never runs on this world (asked by Lane E,
	// measured on its registering world: three results per shard with it, one
	// without).
	built := node.pcf.coreData.EnableEpochsHandler().(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	built.AddActiveFlags(common.DynamicESDTFlag, common.ESDTMetadataContinuousCleanupFlag)
	inEpoch := built.IsFlagEnabledInEpochCalled
	built.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		if flag == common.DynamicESDTFlag || flag == common.ESDTMetadataContinuousCleanupFlag {
			return true
		}
		return inEpoch(flag, epoch)
	}
	owner, err := node.pcf.newDRWAFinalityImport(node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	installed, isMeta := owner.(*drwaMetaFinalityImport)
	require.True(t, isMeta)
	return installed
}
