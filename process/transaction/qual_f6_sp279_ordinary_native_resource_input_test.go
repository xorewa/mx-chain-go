package transaction_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	commonMocks "github.com/multiversx/mx-chain-go/testscommon/common"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The same ordinary transaction processor writes the actual native fee
// accumulator, with native gas-computation data and active stock schedule
// read by the existing pricing owner. This fixture is detached: accounts
// are local ordinary in-memory objects; normal mini-block preprocessing
// computes and records the gas using its actual native owner, without
// constructing a consensus block or applying anything to a chain.
// No network, protected operation, tariff or regulated funding is involved.
func TestQualF6SP279OrdinaryNativeResourceInput(t *testing.T) {
	path := filepath.Join("..", "..", "cmd", "node", "config")
	cfg, err := common.LoadEconomicsConfig(filepath.Join(path, "economics.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(path, "enableEpochs.toml"))
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochs)
	require.NoError(t, err)
	shard, err := sharding.NewMultiShardCoordinator(1, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	version := versioning.NewTxVersionChecker(1)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: cfg, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochs, EnableEpochsHandler: flags, TxVersionChecker: version,
		PubkeyConverter: converter, ShardCoordinator: shard,
	})
	require.NoError(t, err)
	notifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: epochCfg.GasSchedule, ConfigDir: filepath.Join(path, "gasSchedules"),
		EpochNotifier: epochs, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(notifier.UnRegisterAll)
	pricing, err := drwa.NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	parser, err := parsers.NewESDTTransferParser(codec)
	require.NoError(t, err)
	types, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shard, BuiltInFunctions: builtInFunctions.NewBuiltInFunctionContainer(),
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: parser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	gas, err := preprocess.NewGasComputation(owner, types, flags)
	require.NoError(t, err)
	fee := postprocess.NewFeeAccumulator()
	fee.CreateBlockStarted(scheduled.GasAndFees{})
	gas.Init()

	before, err := pricing.ObserveNativeResourceAccounting(gas, fee)
	require.NoError(t, err)
	wire, err := json.Marshal(notifier.LatestGasScheduleCopy())
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(wire), before.ScheduleSHA256)
	require.Zero(t, before.Provided)
	require.Zero(t, before.ProvidedAsScheduled)
	require.Zero(t, before.Refunded)
	require.Zero(t, before.Penalized)
	require.Zero(t, before.AccumulatedFees.Sign())
	require.Zero(t, before.DeveloperFees.Sign())

	minGas, err := strconv.ParseUint(cfg.FeeSettings.GasLimitSettings[0].MinGasLimit, 10, 64)
	require.NoError(t, err)
	perByte, err := strconv.ParseUint(cfg.FeeSettings.GasPerDataByte, 10, 64)
	require.NoError(t, err)
	price, err := strconv.ParseUint(cfg.FeeSettings.MinGasPrice, 10, 64)
	require.NoError(t, err)
	sender, recipient := bytes.Repeat([]byte{0x44}, 32), bytes.Repeat([]byte{0x55}, 32)
	src, dst := createUserAcc(sender), createUserAcc(recipient)
	opening := big.NewInt(1_000_000_000_000_000)
	require.NoError(t, src.AddToBalance(opening))
	accounts := map[string]state.UserAccountHandler{string(sender): src, string(recipient): dst}
	adb := &stateMock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
		acc, ok := accounts[string(addr)]
		require.True(t, ok)
		return acc, nil
	}}
	args := createArgsForTxProcessor()
	args.Accounts, args.Hasher, args.Marshalizer = adb, hasher, codec
	args.PubkeyConv, args.ShardCoordinator, args.TxTypeHandler = converter, shard, types
	args.ArgsParser, args.EnableEpochsHandler = smartContract.NewArgumentParser(), flags
	args.EconomicsFee, args.TxFeeHandler, args.TxVersionChecker = owner, fee, version
	processor, err := txproc.NewTxProcessor(args)
	require.NoError(t, err)

	// Same actual writer wiring as native processing: one gas owner shared
	// by the preprocessor and pricing readback; one fee accumulator written
	// by the transaction processor. The pool and account store are fixture
	// boundaries, not a node, consensus or admission environment.
	pool := make(map[string]*transaction.Transaction)
	ordinaryTxs, err := preprocess.NewTransactionPreprocessor(preprocess.ArgsTransactionPreProcessor{
		BasePreProcessorArgs: preprocess.BasePreProcessorArgs{
			DataPool: &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
				return &cache.CacherStub{PeekCalled: func(hash []byte) (interface{}, bool) {
					tx, ok := pool[string(hash)]
					return tx, ok
				}}
			}},
			Store: &storageStubs.ChainStorerStub{}, Hasher: hasher, Marshalizer: codec,
			ShardCoordinator: shard, Accounts: adb, AccountsProposal: adb, PubkeyConverter: converter,
			OnRequestTransaction: func(uint32, [][]byte) { t.Fatal("ordinary fixture unexpectedly requested a transaction") },
			GasHandler:           gas, BlockSizeComputation: &testscommon.BlockSizeComputationStub{},
			BalanceComputation: &testscommon.BalanceComputationStub{}, ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{},
			TxExecutionOrderHandler: &commonMocks.TxExecutionOrderHandlerStub{}, EconomicsFee: owner,
			EnableEpochsHandler: flags, EnableRoundsHandler: args.EnableRoundsHandler,
			EpochNotifier: epochs, RoundNotifier: &epochNotifier.RoundNotifierStub{},
		},
		TxProcessor: processor, BlockTracker: &mock.BlockTrackerMock{}, BlockType: block.TxBlock, TxTypeHandler: types,
		ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
		TxCacheSelectionConfig: config.TxCacheSelectionConfig{
			SelectionGasBandwidthIncreasePercent: 400, SelectionGasBandwidthIncreaseScheduledPercent: 260,
			SelectionGasRequested: 10_000_000_000, SelectionMaxNumTxs: 30000, SelectionLoopDurationCheckInterval: 10,
		},
		TxVersionCheckerHandler: version,
	})
	require.NoError(t, err)
	ordinaryTxs.CreateBlockStarted()

	var totalGas uint64
	for nonce, memo := range [][]byte{nil, []byte("ordinary memo")} {
		gasLimit := minGas + uint64(len(memo))*perByte
		tx := &transaction.Transaction{Nonce: uint64(nonce), SndAddr: sender, RcvAddr: recipient,
			Value: big.NewInt(45), GasPrice: price, GasLimit: gasLimit, Data: memo, Version: 1}
		hash, e := core.CalculateHash(codec, hasher, tx)
		require.NoError(t, e)
		provided, receiverGas, e := gas.ComputeGasProvidedByTx(0, 0, tx)
		require.NoError(t, e)
		require.Equal(t, gasLimit, provided)
		require.Equal(t, gasLimit, receiverGas)
		pool[string(hash)] = tx
		reverted, last, partial, e := ordinaryTxs.ProcessMiniBlock(
			&block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{hash}},
			func() bool { return true }, func() bool { return false }, false, false, -1,
			&testscommon.PreProcessorExecutionInfoHandlerMock{}, process.GasProcessingPolicy{},
		)
		require.NoError(t, e)
		require.Empty(t, reverted)
		require.Zero(t, last)
		require.False(t, partial)
		require.Equal(t, gasLimit, gas.GasProvided(hash))
		totalGas += gasLimit
		wantFee := new(big.Int).Mul(new(big.Int).SetUint64(totalGas), new(big.Int).SetUint64(price))
		obs, e := pricing.ObserveNativeResourceAccounting(gas, fee)
		require.NoError(t, e)
		require.Equal(t, before.ScheduleSHA256, obs.ScheduleSHA256)
		require.Equal(t, totalGas, obs.Provided)
		require.Equal(t, wantFee, obs.AccumulatedFees)
		require.Zero(t, obs.ProvidedAsScheduled)
		require.Zero(t, obs.Refunded)
		require.Zero(t, obs.Penalized)
		require.Zero(t, obs.DeveloperFees.Sign())
		require.Equal(t, new(big.Int).Sub(opening, new(big.Int).Add(wantFee, big.NewInt(int64(45*(nonce+1))))), src.GetBalance())
		require.Equal(t, big.NewInt(int64(45*(nonce+1))), dst.GetBalance())
		require.Equal(t, uint64(nonce+1), src.GetNonce())
		t.Logf("ordinary fixture hash=%x schedule=%x cumulative_provided=%d scheduled=%d refunded=%d penalized=%d accumulated_fee=%s developer_fee=%s", hash, obs.ScheduleSHA256, obs.Provided, obs.ProvidedAsScheduled, obs.Refunded, obs.Penalized, obs.AccumulatedFees, obs.DeveloperFees)

		// The diagnostic result is detached and does not modify either owner.
		obs.AccumulatedFees.SetInt64(13)
		obs.DeveloperFees.SetInt64(17)
		recheck, e := pricing.ObserveNativeResourceAccounting(gas, fee)
		require.NoError(t, e)
		require.Equal(t, wantFee, recheck.AccumulatedFees)
		require.Zero(t, recheck.DeveloperFees.Sign())
	}
}
