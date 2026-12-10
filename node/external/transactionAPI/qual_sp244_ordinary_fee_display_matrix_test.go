package transactionAPI

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node/external/timemachine/fee"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

// Historical display and fee arithmetic only. The addresses and short opaque
// labels are synthetic report data, not usable signatures, and no transaction
// is authenticated, submitted, executed or installed.
func TestQualSP244OrdinaryFeeDisplayMatrix(t *testing.T) {
	const gasLimit, gasPrice, processingPrice = uint64(300000), uint64(1000000000), uint64(10000000)
	const refundedGas = uint64(20000)
	mar := &marshal.GogoProtoMarshalizer{}
	sender := bytes.Repeat([]byte{0x31}, 32)
	receiver := bytes.Repeat([]byte{0x32}, 32)
	guardian := bytes.Repeat([]byte{0x33}, 32)
	relayer := bytes.Repeat([]byte{0x34}, 32)
	text := func(address []byte) string {
		value, err := pubKeyConverter.Encode(address)
		require.NoError(t, err)
		return value
	}
	for _, row := range []struct {
		name             string
		guarded, relayed bool
		intrinsic        uint64
	}{{"plain", false, false, 50000}, {"guardian", true, false, 100000},
		{"relay", false, true, 100000}, {"guardian-relay", true, true, 150000}} {
		t.Run(row.name, func(t *testing.T) {
			flags := &enableEpochsHandlerMock.EnableEpochsHandlerStub{
				IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool {
					return flag == common.GasPriceModifierFlag || flag == common.PenalizedTooMuchGasFlag ||
						flag == common.FixRelayedBaseCostFlag || flag == common.RelayedTransactionsV3Flag
				},
			}
			cfg := testscommon.GetEconomicsConfig()
			// The historical classifier is a test-supplied accounting input,
			// not a guardian verification or admission decision.
			econ, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
				ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
				Economics:          &cfg, EnableEpochsHandler: flags,
				TxVersionChecker: &testscommon.TxVersionCheckerStub{
					IsGuardedTransactionCalled: func(tx *transaction.Transaction) bool { return len(tx.GuardianAddr) != 0 },
				},
				EpochNotifier:    &epochNotifier.EpochNotifierStub{},
				PubkeyConverter:  &testscommon.PubkeyConverterStub{},
				ShardCoordinator: &testscommon.ShardsCoordinatorMock{},
			})
			require.NoError(t, err)
			nativeFee, err := fee.NewFeeComputer(econ)
			require.NoError(t, err)
			calculator := fee.NewTestFeeComputer(nativeFee)
			args := createMockArgAPITransactionProcessor()
			args.Marshalizer, args.AddressPubKeyConverter = mar, pubKeyConverter
			args.EnableEpochsHandler, args.FeeComputer = flags, calculator
			reader, err := NewAPITransactionProcessor(args)
			require.NoError(t, err)
			source := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(7),
				GasLimit: gasLimit, GasPrice: gasPrice, Signature: []byte{1}}
			if row.guarded {
				source.GuardianAddr, source.GuardianSignature = guardian, []byte{2}
			}
			payer := sender
			if row.relayed {
				source.RelayerAddr, source.RelayerSignature = relayer, []byte{3}
				payer = relayer
			}
			raw, err := mar.Marshal(source)
			require.NoError(t, err)
			initial := row.intrinsic*gasPrice + (gasLimit-row.intrinsic)*processingPrice
			for _, refund := range []bool{false, true} {
				report, err := reader.UnmarshalTransaction(raw, transaction.TxTypeNormal, 9)
				require.NoError(t, err)
				require.Equal(t, row.relayed, report.IsRelayed)
				if row.guarded {
					require.Equal(t, text(guardian), report.GuardianAddr)
				} else {
					require.Empty(t, report.GuardianAddr)
				}
				if row.relayed {
					require.Equal(t, text(relayer), report.RelayerAddress)
				} else {
					require.Empty(t, report.RelayerAddress)
				}
				reader.PopulateComputedFields(report)
				require.Equal(t, new(big.Int).SetUint64(initial).String(), report.InitiallyPaidFee)
				wantGas, wantFee := row.intrinsic, row.intrinsic*gasPrice
				if refund {
					report.SmartContractResults = []*transaction.ApiSmartContractResult{
						{IsRefund: true, RcvAddr: text(payer), Value: new(big.Int).SetUint64(refundedGas * processingPrice)},
					}
					wantGas, wantFee = gasLimit-refundedGas, initial-refundedGas*processingPrice
				}
				reader.gasUsedAndFeeProcessor.computeAndAttachGasUsedAndFee(report)
				require.Equal(t, wantGas, report.GasUsed)
				require.Equal(t, new(big.Int).SetUint64(wantFee).String(), report.Fee)
				encoded, err := json.Marshal(report)
				require.NoError(t, err)
				t.Logf("ORDINARY_FEE_DISPLAY %s refund=%t %x", row.name, refund, sha256.Sum256(encoded))
			}
		})
	}
}
