package transaction_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Ordinary positive native move-balance accounting in a detached processing
// fixture. The native type handler chooses ordinary direct or relayed V3;
// the fee fixture is fixed and independent of the processor's output.
// No signing, submission, public account, protected or regulated execution.
func TestQualSP244OrdinaryDirectAndRelayedV3FeePayer(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		relayed                 bool
		wantSender, wantRelayer int64
	}{
		{"direct ordinary", false, 48, 50},
		{"relayed ordinary", true, 55, 43},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, destination, relayer := []byte("sSRC"), []byte("user"), []byte("rela")
			tx := &transaction.Transaction{Nonce: 0, SndAddr: sender, RcvAddr: destination, Value: big.NewInt(45), GasPrice: 1, GasLimit: 7}
			if tc.relayed {
				// Ordinary processor fixture, same shape as the existing successful
				// upstream relayed-V3 processor test; not a wire/signature test.
				tx.RelayerAddr = relayer
				tx.Signature = []byte("ssig")
				tx.RelayerSignature = []byte("rsig")
			}
			src, dst, feeAccount := createUserAcc(sender), createUserAcc(destination), createUserAcc(relayer)
			require.NoError(t, src.AddToBalance(big.NewInt(100)))
			require.NoError(t, dst.AddToBalance(big.NewInt(10)))
			require.NoError(t, feeAccount.AddToBalance(big.NewInt(50)))
			accounts := map[string]state.UserAccountHandler{string(sender): src, string(destination): dst, string(relayer): feeAccount}
			adb := &stateMock.AccountsStub{
				LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
					found, ok := accounts[string(address)]
					require.True(t, ok)
					return found, nil
				},
			}
			shard, err := sharding.NewMultiShardCoordinator(1, 0)
			require.NoError(t, err)
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.RelayedTransactionsV3Flag, common.PenalizedTooMuchGasFlag)
			converter := testscommon.NewPubkeyConverterMock(4)
			parser, err := parsers.NewESDTTransferParser(&mock.MarshalizerMock{})
			require.NoError(t, err)
			typeHandler, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
				PubkeyConverter: converter, ShardCoordinator: shard,
				BuiltInFunctions: builtInFunctions.NewBuiltInFunctionContainer(),
				ArgumentParser:   parsers.NewCallArgsParser(), ESDTTransferParser: parser, EnableEpochsHandler: flags,
			})
			require.NoError(t, err)
			economics := feeHandlerMock()
			economics.ComputeMoveBalanceFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(7) }
			economics.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(7) }
			recordedFees := big.NewInt(0)
			feeEvents := 0
			args := createArgsForTxProcessor()
			args.Accounts = adb
			args.ShardCoordinator = shard
			args.TxTypeHandler = typeHandler
			args.PubkeyConv = converter
			args.ArgsParser = smartContract.NewArgumentParser()
			args.EnableEpochsHandler = flags
			args.EconomicsFee = economics
			args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(cost, developer *big.Int, _ []byte) {
				require.Zero(t, developer.Sign())
				feeEvents++
				recordedFees.Add(recordedFees, cost)
			}}
			processor, err := txproc.NewTxProcessor(args)
			require.NoError(t, err)
			code, err := processor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			require.Equal(t, big.NewInt(tc.wantSender), src.GetBalance())
			require.Equal(t, big.NewInt(55), dst.GetBalance())
			require.Equal(t, big.NewInt(tc.wantRelayer), feeAccount.GetBalance())
			require.Equal(t, uint64(1), src.GetNonce())
			require.Zero(t, dst.GetNonce())
			require.Zero(t, feeAccount.GetNonce())
			require.Equal(t, 1, feeEvents)
			require.Equal(t, big.NewInt(7), recordedFees)
			total := new(big.Int).Add(src.GetBalance(), dst.GetBalance())
			total.Add(total, feeAccount.GetBalance())
			total.Add(total, recordedFees)
			require.Equal(t, big.NewInt(160), total)
		})
	}
}
