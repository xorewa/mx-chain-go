package drwa

import (
	"encoding/hex"
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/stretchr/testify/require"
)

// This native fee check uses the installed candidate's economics and gas
// schedule. The derived limit is a construction candidate; only the full U13
// route can measure its exact paid requirement and native refund.
func x40Q01R3NativeEconomics(t *testing.T) (process.FeeHandler, uint64, sharding.Coordinator, core.PubkeyConverter) {
	return x40Q01R3NativeEconomicsAtEpoch(t, 0)
}

func x40Q01R3NativeEconomicsAtEpoch(t *testing.T, epoch uint32) (process.FeeHandler, uint64, sharding.Coordinator, core.PubkeyConverter) {
	t.Helper()
	path := filepath.Join("..", "..", "cmd", "node", "config")
	cfg, err := common.LoadEconomicsConfig(filepath.Join(path, "economics.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(path, "enableEpochs.toml"))
	require.NoError(t, err)
	epochNotifier := forking.NewGenericEpochNotifier()
	t.Cleanup(epochNotifier.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochNotifier)
	require.NoError(t, err)
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	fee, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: cfg, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochNotifier, EnableEpochsHandler: flags,
		TxVersionChecker: versioning.NewTxVersionChecker(1), PubkeyConverter: converter, ShardCoordinator: coord,
	})
	require.NoError(t, err)
	notifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: epochCfg.GasSchedule, ConfigDir: filepath.Join(path, "gasSchedules"),
		EpochNotifier: epochNotifier, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(notifier.UnRegisterAll)
	if epoch != 0 {
		epochNotifier.CheckEpoch(&block.Header{Epoch: epoch})
	}
	builtInCost := notifier.LatestGasSchedule()["BuiltInCost"][core.BuiltInFunctionESDTTransfer]
	require.EqualValues(t, 200000, builtInCost, "installed V9 built-in cost")
	return fee, builtInCost, coord, converter
}

func TestX40Q01R3ValidOriginalAndHostileSample(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, coord, converter := x40Q01R3NativeEconomics(t)
	require.EqualValues(t, 0, coord.ComputeId(payer))
	// Exact Q01 r2 R1 tariffs; the r4 amendment admits the new synthetic payer
	// for in-process engineering, not for execution or authentic-source credit.
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	leg, err := carrierLegGas(price)
	require.NoError(t, err)
	require.EqualValues(t, 590, leg)
	reserve := price.Source + leg
	require.EqualValues(t, 1590, reserve)
	destination, err := hex.DecodeString("4141414141414141414141414141414141414141414141414141414141414101")
	require.NoError(t, err)
	require.NotEqual(t, coord.ComputeId(payer), coord.ComputeId(destination))
	tx := &transaction.Transaction{Nonce: 0, SndAddr: payer, RcvAddr: destination,
		Value: big.NewInt(0), GasPrice: 1, GasLimit: 30000,
		Data:    []byte("ESDTTransfer@544f4b454e2d616263646566@07"),
		ChainID: []byte("T"), Version: 1}
	require.ErrorIs(t, fee.CheckValidityTxValues(tx), process.ErrInsufficientGasPriceInTx)
	tx.GasPrice = fee.MinGasPrice()
	require.EqualValues(t, 1000000000, tx.GasPrice, "cmd/node/config/economics.toml:61")
	require.ErrorIs(t, fee.CheckValidityTxValues(tx), process.ErrInsufficientGasLimitInTx)
	base := fee.ComputeGasLimit(tx)
	// This candidate covers native baseline/data, source ESDTTransfer and
	// the exact source plus isolated terminal Q01 reserve. The full route
	// must measure any additional work before adopting a final gas limit.
	tx.GasLimit = base + builtInCost + reserve
	require.LessOrEqual(t, tx.GasLimit, uint64(600000000), "cmd/node/config/economics.toml:59")
	require.NoError(t, fee.CheckValidityTxValues(tx))
	signing, err := tx.GetDataForSigning(converter, qualNativeTxSignMarshalizer, qualNativeTxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = qualNativeSingleSigner.Sign(key, signing)
	require.NoError(t, err)
	require.NoError(t, fee.CheckValidityTxValues(tx))
	t.Logf("X40_Q01_R3_VALID_ORIGINAL payer=%x beneficiary=%x gas_price=%d base=%d builtin=%d reserve=%d candidate_gas_limit=%d", payer, payer, tx.GasPrice, base, builtInCost, reserve, tx.GasLimit)
}

func TestX40Q01R3NativeOriginalAuthorization(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	// This exercises the installed native transaction processor's signed
	// original authorization with the synthetic payer. The selected executor
	// captures authorization; it does not yet debit the regulated token.
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
		key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price, hostileSample: true,
	})
	require.Equal(t, payer, w.tx.SndAddr)
	require.Equal(t, payer, w.facts.FeePayer)
	require.Equal(t, price, w.price)
	require.True(t, w.auth.MatchesOriginal(w.tx, w.source.Coordinator.SelfId()))
	require.NoError(t, fee.CheckValidityTxValues(w.tx))
	require.Equal(t, fee.ComputeGasLimit(w.tx)+builtInCost+uint64(1590), w.tx.GasLimit)
	t.Logf("X40_Q01_R4_AUTHORIZED_ORIGINAL payer=%x native_original_hash=%x gas_price=%d gas_limit=%d nonce=%d", payer, w.facts.OriginalHash, w.tx.GasPrice, w.tx.GasLimit, w.tx.Nonce)
}
