package vm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/factory/shard"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks/counters"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts/defaults"
)

// SP2-18, the adversarial half (Lane S's case list CASE_LIST.md,
// dca0d106...), the cases that need the TRANSACTION processor of an
// execution shard: R1 and R3 at transaction level (direct and relayed v3),
// G5 (a guarded account's transaction without or with the wrong guardian),
// G6 (native relay constraints on guardian operations), G8 (a guardian
// operation in a failed transaction and in a reverted block).
//
// The world is the upstream VM test context of this package: the real shard
// transaction processor, smart-contract processor, built-in functions,
// guarded-account handler and fee handling, through the exported
// CreateTxProcessorWithOneSCExecutorWithVMs. ONE input differs from
// CreateVMAndBlockchainHookAndDataPool, of which qualSP218SVMAndHook is a
// copy: on the DRWA node the hook is given the production built-in admission
// (drwa.NewBuiltInAdmission over a classifier that calls B regulated) and an
// enforcement predicate that is always on - what the factory's
// setDRWABuiltInAdmission gives a shard hook (factory/processing/
// drwaClassification.go L183-201). The classifier stands for the finalized
// registry import. The native node is the same context without the two.

const (
	qualSP218SRegulated = "REGB-abcdef"
	qualSP218SOrdinary  = "ORDA-abcdef"
	qualSP218SGasPrice  = uint64(10)
)

type qualSP218SClassifier struct{}

func (qualSP218SClassifier) ClassifyToken(tokenID []byte) (bool, error) {
	return string(tokenID) == qualSP218SRegulated, nil
}
func (qualSP218SClassifier) IsInterfaceNil() bool { return false }

// qualSP218SVMAndHook is CreateVMAndBlockchainHookAndDataPool with, when
// drwaOn, the DRWA admission and its predicate set in the hook's arguments;
// nothing else differs.
func qualSP218SVMAndHook(accnts state.AccountsAdapter, gasSchedule core.GasScheduleNotifier, vmConfig *config.VirtualMachineConfig,
	shardCoordinator sharding.Coordinator, wasmVMChangeLocker common.Locker, epochNotifierInstance process.EpochNotifier,
	enableEpochsHandler common.EnableEpochsHandler, chainHandler data.ChainHandler, guardedAccountHandler vmcommon.GuardedAccountHandler,
	drwaOn bool) (process.VirtualMachinesContainer, *hooks.BlockChainHookImpl, dataRetriever.PoolsHolder) {
	dnsV2Decoded, _ := TestAddressPubkeyConverter.Decode(DNSV2Address)
	argsBuiltIn := builtInFunctions.ArgsCreateBuiltInFunctionContainer{
		GasSchedule:               gasSchedule,
		MapDNSAddresses:           map[string]struct{}{string(dnsAddr): {}},
		MapDNSV2Addresses:         map[string]struct{}{string(dnsV2Decoded): {}, string(dnsAddr): {}},
		Marshalizer:               integrationtests.TestMarshalizer,
		Accounts:                  accnts,
		ShardCoordinator:          shardCoordinator,
		EpochNotifier:             epochNotifierInstance,
		EnableEpochsHandler:       enableEpochsHandler,
		MaxNumNodesInTransferRole: 100,
		GuardedAccountHandler:     guardedAccountHandler,
	}
	argsBuiltIn.AutomaticCrawlerAddresses = integrationTests.GenerateOneAddressPerShard(argsBuiltIn.ShardCoordinator)
	builtInFuncFactory, _ := builtInFunctions.CreateBuiltInFunctionsFactory(argsBuiltIn)
	esdtTransferParser, _ := parsers.NewESDTTransferParser(integrationtests.TestMarshalizer)
	counter, _ := counters.NewUsageCounter(esdtTransferParser, enableEpochsHandler)
	datapool := dataRetrieverMock.NewPoolsHolderMock()
	args := hooks.ArgBlockChainHook{
		Accounts:                 accnts,
		PubkeyConv:               pubkeyConv,
		StorageService:           &storageStubs.ChainStorerStub{},
		BlockChain:               chainHandler,
		ShardCoordinator:         shardCoordinator,
		Marshalizer:              integrationtests.TestMarshalizer,
		Uint64Converter:          &mock.Uint64ByteSliceConverterMock{},
		BuiltInFunctions:         builtInFuncFactory.BuiltInFunctionContainer(),
		NFTStorageHandler:        builtInFuncFactory.NFTStorageHandler(),
		GlobalSettingsHandler:    builtInFuncFactory.ESDTGlobalSettingsHandler(),
		DataPool:                 datapool,
		CompiledSCPool:           datapool.SmartContracts(),
		NilCompiledSCStore:       true,
		ConfigSCStorage:          *defaultStorageConfig(),
		EpochNotifier:            epochNotifierInstance,
		EnableEpochsHandler:      enableEpochsHandler,
		GasSchedule:              gasSchedule,
		Counter:                  counter,
		MissingTrieNodesNotifier: &testscommon.MissingTrieNodesNotifierStub{},
		EpochStartTrigger:        &testscommon.EpochStartTriggerStub{},
		RoundHandler:             &testscommon.RoundHandlerMock{},
	}
	if drwaOn {
		// THE DIFFERENCE: what setDRWABuiltInAdmission gives a shard hook.
		args.DRWABuiltInAdmission = drwa.NewBuiltInAdmission(qualSP218SClassifier{})
		args.DRWABuiltInEnforcedAt = func(uint32, uint64) bool { return true }
	}
	blockChainHookImpl, err := hooks.NewBlockChainHookImpl(args)
	if err != nil {
		panic(err)
	}
	vmFactory, err := shard.NewVMContainerFactory(shard.ArgVMContainerFactory{
		Config: *vmConfig, BlockGasLimit: uint64(0xFFFFFFFFFFFFFFFF), GasSchedule: gasSchedule, BlockChainHook: blockChainHookImpl,
		BuiltInFunctions: args.BuiltInFunctions, EpochNotifier: epochNotifierInstance, EnableEpochsHandler: enableEpochsHandler,
		WasmVMChangeLocker: wasmVMChangeLocker, ESDTTransferParser: esdtTransferParser, Hasher: integrationtests.TestHasher, PubKeyConverter: pubkeyConv,
	})
	if err != nil {
		panic(err)
	}
	vmContainer, err := vmFactory.Create()
	if err != nil {
		panic(err)
	}
	blockChainHook, _ := vmFactory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	_ = builtInFuncFactory.SetPayableHandler(blockChainHook)
	_ = builtInFuncFactory.SetBlockchainHook(blockChainHook)
	return vmContainer, blockChainHook, datapool
}

// qualSP218STx is the context: CreatePreparedTxProcessorWithVMConfigWith
// ShardCoordinatorDBAndGasAndRoundConfig's construction with the hook above.
func qualSP218STx(t *testing.T, drwaOn bool) *VMTestContext {
	t.Helper()
	return qualSP218STxWith(t, drwaOn, nil)
}

// qualSP218STxWith builds the context over an accounts DB whose state-access
// collector is the given one (nil: the upstream test DB with the disabled
// collector).
func qualSP218STxWith(t *testing.T, drwaOn bool, collector state.StateAccessesCollector) *VMTestContext {
	t.Helper()
	return qualSP218STxEpochs(t, drwaOn, collector, config.EnableEpochs{}, nil)
}

// qualSP218STxEpochs is qualSP218STxWith over the given activation epochs
// (the zero value activates every flag at epoch 0); wrap, when not nil,
// wraps the node's flag handler before anything is built over it.
func qualSP218STxEpochs(t *testing.T, drwaOn bool, collector state.StateAccessesCollector, enableEpochsConfig config.EnableEpochs,
	wrap func(common.EnableEpochsHandler) common.EnableEpochsHandler) *VMTestContext {
	t.Helper()
	gasMap := wasmConfig.MakeGasMapForTests()
	defaults.FillGasMapInternal(gasMap, 1)
	gasSchedule := mock.NewGasScheduleNotifierMock(gasMap)
	feeAccumulator := postprocess.NewFeeAccumulator()
	epochNotifierInstance := forking.NewGenericEpochNotifier()
	var enableEpochsHandler common.EnableEpochsHandler
	enableEpochsHandler, _ = enablers.NewEnableEpochsHandler(enableEpochsConfig, epochNotifierInstance)
	if wrap != nil {
		enableEpochsHandler = wrap(enableEpochsHandler)
	}
	var accounts *state.AccountsDB
	if collector == nil {
		accounts = integrationtests.CreateAccountsDB(integrationtests.CreateMemUnit(), enableEpochsHandler)
	} else {
		accounts = qualSP218SAccountsDB(t, enableEpochsHandler, collector)
	}
	locker := &sync.RWMutex{}
	roundNotifierInstance := forking.NewGenericRoundNotifier()
	chainHandler := &testscommon.ChainHandlerStub{}
	shardCoordinator := testscommon.NewMultiShardsCoordinatorMock(2)
	guardedAccountHandler, err := guardian.NewGuardedAccount(integrationtests.TestMarshalizer, epochNotifierInstance, EpochGuardianDelay)
	require.NoError(t, err)
	vmContainer, blockchainHook, pool := qualSP218SVMAndHook(accounts, gasSchedule, createDefaultVMConfig(), shardCoordinator, locker,
		epochNotifierInstance, enableEpochsHandler, chainHandler, guardedAccountHandler, drwaOn)
	res, err := CreateTxProcessorWithOneSCExecutorWithVMs(accounts, vmContainer, blockchainHook, feeAccumulator, shardCoordinator,
		enableEpochsConfig, testscommon.GetDefaultRoundsConfig(), locker, pool, epochNotifierInstance, guardedAccountHandler,
		roundNotifierInstance, chainHandler, 1)
	require.NoError(t, err)
	ctx := &VMTestContext{TxProcessor: res.TxProc, ScProcessor: res.SCProc, Accounts: accounts, BlockchainHook: blockchainHook,
		VMContainer: vmContainer, TxFeeHandler: feeAccumulator, GasHandler: res.GasHandler, ScForwarder: res.IntermediateTxProc, ShardCoordinator: shardCoordinator,
		EconomicsData: res.EconomicsHandler, TxCostHandler: res.CostHandler, TxsLogsProcessor: res.TxLogProc, GasSchedule: gasSchedule,
		EpochNotifier: epochNotifierInstance, EnableEpochsHandler: enableEpochsHandler, ChainHandler: chainHandler,
		Marshalizer: integrationtests.TestMarshalizer, GuardedAccountsHandler: guardedAccountHandler}
	t.Cleanup(ctx.Close)
	return ctx
}

var (
	qualSP218SSender   = bytes.Repeat([]byte{0x11}, 32)
	qualSP218SReceiver = bytes.Repeat([]byte{0x22}, 32)
	qualSP218SRelayer  = bytes.Repeat([]byte{0x33}, 32)
	qualSP218SGuardian = bytes.Repeat([]byte{0x44}, 32)
	qualSP218SOther    = bytes.Repeat([]byte{0x55}, 32)
)

// qualSP218SWorld is the pair of nodes in the same pre-state: every account
// with EGLD, the sender with 100 of each token.
type qualSP218SWorld struct {
	drwa, native *VMTestContext
}

func qualSP218SWorldNew(t *testing.T) *qualSP218SWorld {
	t.Helper()
	w := &qualSP218SWorld{drwa: qualSP218STx(t, true), native: qualSP218STx(t, false)}
	qualSP218SWorldSeed(t, w)
	return w
}

// qualSP218SWorldSeed gives both nodes the same pre-state.
func qualSP218SWorldSeed(t *testing.T, w *qualSP218SWorld) {
	t.Helper()
	for _, ctx := range w.both() {
		for _, address := range [][]byte{qualSP218SSender, qualSP218SReceiver, qualSP218SRelayer, qualSP218SGuardian, qualSP218SOther} {
			account, err := ctx.Accounts.LoadAccount(address)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			require.NoError(t, user.AddToBalance(big.NewInt(1_000_000_000_000)))
			if bytes.Equal(address, qualSP218SSender) {
				for _, token := range []string{qualSP218SRegulated, qualSP218SOrdinary} {
					value, err := integrationtests.TestMarshalizer.Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(100)})
					require.NoError(t, err)
					require.NoError(t, user.SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+token), value))
				}
			}
			require.NoError(t, ctx.Accounts.SaveAccount(user))
		}
		_, err := ctx.Accounts.Commit()
		require.NoError(t, err)
	}
}

func (w *qualSP218SWorld) both() []*VMTestContext { return []*VMTestContext{w.drwa, w.native} }

func (w *qualSP218SWorld) epoch(e uint32) {
	for _, ctx := range w.both() {
		ctx.EpochNotifier.CheckEpoch(&block.Header{Epoch: e})
	}
}

func qualSP218SNonce(t *testing.T, ctx *VMTestContext, address []byte) uint64 {
	t.Helper()
	account, err := ctx.Accounts.LoadAccount(address)
	require.NoError(t, err)
	return account.GetNonce()
}

func qualSP218SToken(t *testing.T, ctx *VMTestContext, address []byte, token string) int64 {
	t.Helper()
	account, err := ctx.Accounts.LoadAccount(address)
	require.NoError(t, err)
	if len(account.(state.UserAccountHandler).GetRootHash()) == 0 {
		return 0 // no data trie: no token
	}
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + token))
	require.NoError(t, err)
	if len(raw) == 0 {
		return 0
	}
	value := &esdt.ESDigitalToken{}
	require.NoError(t, integrationtests.TestMarshalizer.Unmarshal(value, raw))
	return value.Value.Int64()
}

func qualSP218SEGLD(t *testing.T, ctx *VMTestContext, address []byte) *big.Int {
	t.Helper()
	account, err := ctx.Accounts.LoadAccount(address)
	require.NoError(t, err)
	return account.(state.UserAccountHandler).GetBalance()
}

type qualSP218SOutcome struct {
	code   vmcommon.ReturnCode
	err    string
	root   []byte
	fees   string
	nonces [2]uint64
	egld   [3]string
}

// run builds the transaction with the sender's current nonce on ctx, applies
// it, commits, and returns what a failed or applied transaction leaves.
func qualSP218SRun(t *testing.T, ctx *VMTestContext, build func(nonce uint64) *dataTransaction.Transaction) qualSP218SOutcome {
	t.Helper()
	tx := build(qualSP218SNonce(t, ctx, qualSP218SSender))
	ctx.CreateBlockStarted()
	code, err := ctx.TxProcessor.ProcessTransaction(tx)
	out := qualSP218SOutcome{code: code}
	if err != nil {
		out.err = err.Error()
	}
	_, commitErr := ctx.Accounts.Commit()
	require.NoError(t, commitErr)
	out.root, commitErr = ctx.Accounts.RootHash()
	require.NoError(t, commitErr)
	out.fees = ctx.TxFeeHandler.GetAccumulatedFees().String()
	out.nonces = [2]uint64{qualSP218SNonce(t, ctx, qualSP218SSender), qualSP218SNonce(t, ctx, qualSP218SRelayer)}
	for i, address := range [][]byte{qualSP218SSender, qualSP218SRelayer, qualSP218SGuardian} {
		out.egld[i] = qualSP218SEGLD(t, ctx, address).String()
	}
	return out
}

func qualSP218STransfer(token string, amount int64, gasLimit uint64) func(uint64) *dataTransaction.Transaction {
	return func(nonce uint64) *dataTransaction.Transaction {
		return &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SSender, RcvAddr: qualSP218SReceiver,
			GasPrice: qualSP218SGasPrice, GasLimit: gasLimit,
			Data: []byte(core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString([]byte(token)) + "@" + hex.EncodeToString(big.NewInt(amount).Bytes()))}
	}
}

func qualSP218SRelayed(inner func(uint64) *dataTransaction.Transaction) func(uint64) *dataTransaction.Transaction {
	return func(nonce uint64) *dataTransaction.Transaction {
		tx := inner(nonce)
		tx.RelayerAddr, tx.RelayerSignature = qualSP218SRelayer, []byte("relayer-signature")
		tx.GasLimit += 50_000
		return tx
	}
}
