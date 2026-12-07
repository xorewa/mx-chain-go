package economics_test

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	statusMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
)

// Observe the actual native stock economics source at the configured epoch
// boundaries. The public ordinary result data is the same nominal data from
// F4's ordinary result round fixture. This is fee arithmetic only: no original,
// result carrier, signature, account, transaction execution or tariff is admitted.
func TestQualF6OrdinaryStockNativeFeeSource(t *testing.T) {
	path := filepath.Join("..", "..", "cmd", "node", "config")
	fees, err := common.LoadEconomicsConfig(filepath.Join(path, "economics.toml"))
	require.NoError(t, err)
	main, err := common.LoadMainConfig(filepath.Join(path, "config.toml"))
	require.NoError(t, err)
	enabled, err := common.LoadEpochConfig(filepath.Join(path, "enableEpochs.toml"))
	require.NoError(t, err)
	require.Len(t, enabled.GasSchedule.GasScheduleByEpochs, 1)
	schedule, err := common.LoadGasScheduleConfig(filepath.Join(path, "gasSchedules", enabled.GasSchedule.GasScheduleByEpochs[0].FileName))
	require.NoError(t, err)
	processorWork := schedule[common.BuiltInCost][core.BuiltInFunctionESDTTransfer]
	require.Equal(t, uint64(200000), processorWork)

	// Native constructors and real public configuration, without starting a node.
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(enabled.EnableEpochs, epochs)
	require.NoError(t, err)
	params, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParameters:         main.GeneralSettings.ChainParametersByEpoch,
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	addressConverter, err := pubkeyConverter.NewBech32PubkeyConverter(main.AddressPubkeyConverter.Length, main.AddressPubkeyConverter.Hrp)
	require.NoError(t, err)
	validatorConverter, err := pubkeyConverter.NewHexPubkeyConverter(main.ValidatorPubkeyConverter.Length)
	require.NoError(t, err)
	rawNodes, err := os.ReadFile(filepath.Join(path, "nodesSetup.json"))
	require.NoError(t, err)
	var nodesConfig config.NodesConfig
	require.NoError(t, json.Unmarshal(rawNodes, &nodesConfig))
	nodes, err := sharding.NewNodesSetup(nodesConfig, params, addressConverter, validatorConverter, main.GeneralSettings.GenesisMaxNumberOfShards)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(nodes.NumberOfShards(), 0)
	require.NoError(t, err)
	economicsOwner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: fees, ChainParamsHandler: params, EpochNotifier: epochs, EnableEpochsHandler: flags,
		TxVersionChecker: versioning.NewTxVersionChecker(main.GeneralSettings.MinTransactionVersion), PubkeyConverter: addressConverter,
		ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	apiOwner, err := economics.NewAPIEconomicsData(economicsOwner)
	require.NoError(t, err)
	require.False(t, apiOwner.IsInterfaceNil())

	// Epoch notification must expose the same configured ordinary source values.
	var metricPrice string
	var metricMax uint64
	require.NoError(t, economicsOwner.SetStatusHandler(&statusMock.AppStatusHandlerStub{
		SetStringValueHandler: func(key, value string) {
			if key == common.MetricGasPriceModifier {
				metricPrice = value
			}
		},
		SetUInt64ValueHandler: func(key string, value uint64) {
			if key == common.MetricMaxGasPerTransaction {
				metricMax = value
			}
		},
	}))
	price, err := strconv.ParseUint(fees.FeeSettings.MinGasPrice, 10, 64)
	require.NoError(t, err)
	perByte, err := strconv.ParseUint(fees.FeeSettings.GasPerDataByte, 10, 64)
	require.NoError(t, err)
	require.Equal(t, uint64(1000000000), price)
	require.Equal(t, uint64(1500), perByte)
	data := []byte("ESDTTransfer@53414d504c452d616263646566@07")
	for _, row := range fees.FeeSettings.GasLimitSettings {
		epoch := row.EnableEpoch
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			epochs.CheckEpoch(&block.Header{Epoch: epoch})
			minimum, e := strconv.ParseUint(row.MinGasLimit, 10, 64)
			require.NoError(t, e)
			limit, e := strconv.ParseUint(row.MaxGasLimitPerTx, 10, 64)
			require.NoError(t, e)
			modifier := 1.0
			if epoch >= enabled.EnableEpochs.GasPriceModifierEnableEpoch {
				modifier = fees.FeeSettings.GasPriceModifier
			}
			processingPrice := uint64(float64(price) * modifier)
			moveGas := minimum + uint64(len(data))*perByte
			gas := moveGas + processorWork
			tx := &transaction.Transaction{GasPrice: price, GasLimit: gas, Value: big.NewInt(0), Data: data}
			moveFee := new(big.Int).SetUint64(moveGas * price)
			processingFee := new(big.Int).SetUint64(processorWork * processingPrice)
			total := new(big.Int).Add(moveFee, processingFee)
			require.Equal(t, gas, tx.GetGasLimit())
			require.Equal(t, moveGas, economicsOwner.ComputeGasLimit(tx))
			observedMove, observedProcessing := economicsOwner.SplitTxGasInCategories(tx)
			require.Equal(t, moveGas, observedMove)
			require.Equal(t, processorWork, observedProcessing)
			require.Equal(t, processingPrice, economicsOwner.GasPriceForProcessing(tx))
			require.Equal(t, moveFee, economicsOwner.ComputeMoveBalanceFee(tx))
			require.Equal(t, processingFee, economicsOwner.ComputeFeeForProcessing(tx, processorWork))
			require.Equal(t, total, economicsOwner.ComputeTxFee(tx))
			require.Equal(t, moveFee, economicsOwner.ComputeTxFeeBasedOnGasUsed(tx, moveGas))
			require.Equal(t, total, economicsOwner.ComputeTxFeeBasedOnGasUsed(tx, gas))
			balance := new(big.Int).Set(total)
			available, e := economicsOwner.ComputeGasLimitBasedOnBalance(tx, balance)
			require.NoError(t, e)
			require.Equal(t, gas, available)
			require.Equal(t, total, balance)
			// The ordinary native move-balance processor sends its move cost
			// and zero developer fee to the existing fee accumulator. Exercise
			// that accounting interface with the source-owned computed amount;
			// no original or execution receipt is produced here.
			ordinaryMove := &transaction.Transaction{GasPrice: price, GasLimit: minimum, Value: big.NewInt(1)}
			ordinaryMoveFee := new(big.Int).SetUint64(minimum * price)
			require.Equal(t, ordinaryMoveFee, economicsOwner.ComputeTxFee(ordinaryMove))
			require.NoError(t, apiOwner.CheckValidityTxValues(ordinaryMove))
			accumulator := postprocess.NewFeeAccumulator()
			accumulator.CreateBlockStarted(scheduled.GasAndFees{})
			accumulator.ProcessTransactionFee(economicsOwner.ComputeMoveBalanceFee(ordinaryMove), big.NewInt(0), []byte("ordinary fee observation"))
			require.Equal(t, ordinaryMoveFee, accumulator.GetAccumulatedFees())
			require.Zero(t, accumulator.GetDeveloperFees().Sign())
			require.NoError(t, apiOwner.CheckValidityTxValues(tx))
			require.Equal(t, limit, economicsOwner.MaxGasLimitPerTx())
			require.Equal(t, limit, metricMax)
			require.Equal(t, fmt.Sprintf("%g", modifier), metricPrice)

			// A nominal partial ordinary fee refund preserves both the paid fee
			// and gas-unit arithmetic. This is not a produced return carrier.
			refundGas := processorWork / 4
			refund := new(big.Int).SetUint64(refundGas * processingPrice)
			spentGas, spentFee := economicsOwner.ComputeGasUsedAndFeeBasedOnRefundValue(tx, refund)
			require.Equal(t, gas-refundGas, spentGas)
			require.Equal(t, new(big.Int).Sub(total, refund), spentFee)
			require.Equal(t, refundGas, economicsOwner.ComputeGasUnitsFromRefundValue(tx, refund, epoch))

			// A native ordinary SCR uses the existing result fee category, not
			// the original move/data component or an invented refund tariff.
			result := &smartContractResult.SmartContractResult{GasLimit: processorWork, GasPrice: price, Value: big.NewInt(0), Data: data}
			require.Zero(t, economicsOwner.ComputeMoveBalanceFee(result).Sign())
			require.Equal(t, processingFee, economicsOwner.ComputeTxFee(result))
			require.NoError(t, economicsOwner.CheckValidityTxValues(result))

			t.Logf("ordinary stock fee source epoch=%d configured_max=%d intrinsic=%d processing_fixture=%d price_move=%d price_process=%d total=%s refund_units=%d refund_value=%s spent=%s result_fee=%s",
				epoch, limit, moveGas, processorWork, price, processingPrice, total, refundGas, refund, spentFee, processingFee)
		})
	}
}
