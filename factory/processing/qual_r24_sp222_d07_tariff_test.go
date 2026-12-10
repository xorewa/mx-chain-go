package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/testscommon"
	chainMocks "github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

// Synthetic native economics profile, not a deferred tariff selection.
// Source-epoch and current-epoch arithmetic must remain distinct.
func TestQualR24SP222D07SourceEraNativeTariff(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	cfg := testscommon.GetEconomicsConfig()
	cfg.FeeSettings.BlockCapacityOverestimationFactor = 100
	cfg.FeeSettings.PercentDecreaseLimitsStep = 10
	for i := range cfg.RewardsSettings.RewardsConfigByEpoch {
		r := &cfg.RewardsSettings.RewardsConfigByEpoch[i]
		r.ProtocolSustainabilityAddress = hex.EncodeToString(n.sender)
		r.EcosystemGrowthAddress = hex.EncodeToString(n.sender)
		r.GrowthDividendAddress = hex.EncodeToString(n.sender)
	}
	source, later := uint32(12), uint32(13)
	current := source
	flags := qualLanetP43Flags()
	flags.GetCurrentEpochCalled = func() uint32 { return current }
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.PenalizedTooMuchGasFlag || (flag == common.GasPriceModifierFlag && epoch >= later)
	}
	fees, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: &cfg, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
		ChainParamsHandler: &chainMocks.ChainParametersHolderMock{}, EpochNotifier: &epochNotifier.EpochNotifierStub{},
		EnableEpochsHandler: flags, PubkeyConverter: n.pcf.coreData.AddressPubKeyConverter(), ShardCoordinator: n.pcf.bootstrapComponents.ShardCoordinator(),
	})
	require.NoError(t, err)
	// Same ordinary transfer gas inputs used by the retained shard oracle.
	tx := &transaction.Transaction{SndAddr: n.sender, RcvAddr: n.another, Value: big.NewInt(0),
		GasPrice: 1000000000, GasLimit: 300000, Version: 1, Data: []byte("ESDTTransfer@" + hex.EncodeToString([]byte(qualSP225Ordinary)) + "@0a")}
	move := fees.ComputeGasLimitInEpoch(tx, source)
	require.Less(t, move, tx.GasLimit)
	processing := tx.GasLimit - move
	sourceFee := fees.ComputeFeeForProcessingInEpoch(tx, processing, source)
	require.Equal(t, core.SafeMul(tx.GasPrice, processing), sourceFee)
	current = later
	laterFee := fees.ComputeFeeForProcessing(tx, processing)
	require.Equal(t, core.SafeMul(uint64(float64(tx.GasPrice)*cfg.FeeSettings.GasPriceModifier), processing), laterFee)
	require.NotEqual(t, sourceFee, laterFee)
	require.Equal(t, sourceFee, fees.ComputeFeeForProcessingInEpoch(tx, processing, source))

	// Partition only a finite, existing native ordinary gas limit. The
	// producer's native fee and refund equations use the source epoch.
	for _, epoch := range []uint32{source, later} {
		used := move + processing/2
		prepaid := fees.ComputeTxFeeInEpoch(tx, epoch)
		consumed := fees.ComputeTxFeeBasedOnGasUsedInEpoch(tx, used, epoch)
		refund := new(big.Int).Sub(prepaid, consumed)
		require.Positive(t, refund.Sign())
		gotUsed, gotFee := fees.ComputeGasUsedAndFeeBasedOnRefundValueInEpoch(tx, refund, epoch)
		require.Equal(t, used, gotUsed)
		require.Equal(t, consumed, gotFee)
		require.Equal(t, prepaid, new(big.Int).Add(gotFee, refund))
	}

	// D07 local component only: the existing ordinary transaction's finite
	// gas limit, not a proposed deferred-phase allocation. Feed its exact
	// source-era arithmetic to real native counter owners at a quiescent
	// observation boundary. These are labelled accounting inputs, not
	// evidence of a funded transaction or a protected admission.
	t.Run("finite-native-accounting", func(t *testing.T) {
		minimum, err := strconv.ParseUint(cfg.FeeSettings.GasLimitSettings[0].MinGasLimit, 10, 64)
		require.NoError(t, err)
		perByte, err := strconv.ParseUint(cfg.FeeSettings.GasPerDataByte, 10, 64)
		require.NoError(t, err)
		wantMove := minimum + uint64(len(tx.Data))*perByte
		require.Equal(t, wantMove, move)
		require.Equal(t, wantMove, fees.ComputeGasLimitInEpoch(tx, later))
		require.Positive(t, processing)

		pricing, err := drwa.NewGasScheduleCarrierPricing(n.pcf.gasSchedule)
		require.NoError(t, err)
		schedule, err := json.Marshal(n.pcf.gasSchedule.LatestGasSchedule())
		require.NoError(t, err)
		digest := sha256.Sum256(schedule)
		gas, err := preprocess.NewGasComputation(fees, &testscommon.TxTypeHandlerMock{}, qualLanetP43Flags())
		require.NoError(t, err)
		feeOwner := postprocess.NewFeeAccumulator()
		root, err := n.store.RootHash()
		require.NoError(t, err)
		root = bytes.Clone(root)
		journal := n.store.JournalLen()
		ordinaryCurrent := fees.ComputeTxFee(tx)
		ordinarySource := fees.ComputeTxFeeInEpoch(tx, source)
		require.NotEqual(t, ordinarySource, ordinaryCurrent)

		checkState := func() {
			t.Helper()
			gotRoot, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, gotRoot)
			require.Equal(t, journal, n.store.JournalLen())
			require.Equal(t, ordinaryCurrent, fees.ComputeTxFee(tx))
			require.Equal(t, ordinarySource, fees.ComputeTxFeeInEpoch(tx, source))
			observedSchedule, err := json.Marshal(n.pcf.gasSchedule.LatestGasSchedule())
			require.NoError(t, err)
			require.Equal(t, schedule, observedSchedule)
		}
		read := func(provided, refunded uint64, total *big.Int) drwa.NativeResourceAccounting {
			t.Helper()
			got, err := pricing.ObserveNativeResourceAccounting(gas, feeOwner)
			require.NoError(t, err)
			require.Equal(t, drwa.NativeResourceAccounting{
				ScheduleSHA256: digest, Provided: provided, Refunded: refunded,
				AccumulatedFees: total, DeveloperFees: big.NewInt(0),
			}, got)
			checkState()
			return got
		}
		zero := read(0, 0, big.NewInt(0))
		for _, spent := range []uint64{0, processing / 2, processing} {
			// Both source and current ordinary profiles retain their own
			// prices even at the same current epoch. Use the pre-existing
			// move/processing coefficients and independent integer totals.
			amounts := make([]*big.Int, 2)
			hashes := [][]byte{[]byte("synthetic-source-era"), []byte("synthetic-current-era")}
			for i, epoch := range []uint32{source, later} {
				price := tx.GasPrice
				if epoch == later {
					price = uint64(float64(tx.GasPrice) * cfg.FeeSettings.GasPriceModifier)
				}
				amounts[i] = new(big.Int).Add(core.SafeMul(tx.GasPrice, wantMove), core.SafeMul(price, spent))
				refund := core.SafeMul(price, processing-spent)
				prepaid := new(big.Int).Add(core.SafeMul(tx.GasPrice, wantMove), core.SafeMul(price, processing))
				require.Equal(t, prepaid, fees.ComputeTxFeeInEpoch(tx, epoch))
				require.Equal(t, amounts[i], fees.ComputeTxFeeBasedOnGasUsedInEpoch(tx, move+spent, epoch))
				used, cost := fees.ComputeGasUsedAndFeeBasedOnRefundValueInEpoch(tx, refund, epoch)
				require.Equal(t, move+spent, used)
				require.Equal(t, amounts[i], cost)
				require.Equal(t, prepaid, new(big.Int).Add(cost, refund))
				remaining, err := drwa.CarrierDestinationGas(processing, processing, spent)
				require.NoError(t, err)
				require.Equal(t, processing-spent, remaining)
				require.Equal(t, processing, spent+remaining)
				gas.SetGasProvided(tx.GasLimit, hashes[i])
				gas.SetGasRefunded(remaining, hashes[i])
				feeOwner.ProcessTransactionFee(cost, big.NewInt(0), hashes[i])
				total := new(big.Int).Set(amounts[0])
				if i == 1 {
					total.Add(total, amounts[1])
				}
				read(uint64(i+1)*tx.GasLimit, uint64(i+1)*remaining, total)
			}
			total := new(big.Int).Add(amounts[0], amounts[1])
			both := read(2*tx.GasLimit, 2*(processing-spent), total)
			for _, tc := range []struct{ provided, work, used uint64 }{
				{processing - 1, processing, spent},
				{processing, processing, processing + 1},
			} {
				remaining, err := drwa.CarrierDestinationGas(tc.provided, tc.work, tc.used)
				require.ErrorIs(t, err, drwa.ErrCarrierUnderfunded)
				require.Zero(t, remaining)
				require.Equal(t, both, read(2*tx.GasLimit, 2*(processing-spent), total))
			}
			// Removing only the source observation must preserve the
			// current-era owner's entire contribution, then return to zero.
			for i := range hashes {
				gas.RemoveGasProvided(hashes[i : i+1])
				gas.RemoveGasRefunded(hashes[i : i+1])
				feeOwner.RevertFees(hashes[i : i+1])
				if i == 0 {
					read(tx.GasLimit, processing-spent, amounts[1])
				} else {
					require.Equal(t, zero, read(0, 0, big.NewInt(0)))
				}
			}
			require.Equal(t, total, both.AccumulatedFees, "the detached prior observation is unchanged")
		}
	})
}
