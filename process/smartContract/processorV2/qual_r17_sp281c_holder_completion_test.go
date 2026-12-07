package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The internal terminal service is not an admission interface. An absent VM
// result or a failed account service must leave its continuation unpublished.
func TestQualR17HolderCompletionServiceUnavailable(t *testing.T) {
	readErr := errors.New("account service unavailable")
	for _, tc := range []struct {
		name   string
		output *vmcommon.VMOutput
		kind   process.TransactionType
		want   error
		reads  int
	}{
		{"no VM result", nil, process.BuiltInFunctionCall, vm.ErrDRWAExecution, 0},
		{"VM reported failure", &vmcommon.VMOutput{ReturnCode: vmcommon.ExecutionFailed}, process.BuiltInFunctionCall, vm.ErrDRWAExecution, 0},
		{"ordinary movement has no built-in completion", &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}, process.MoveBalance, vm.ErrDRWAExecution, 0},
		{"account service stopped", &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}, process.BuiltInFunctionCall, readErr, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			reads, writes, completes := 0, 0, 0
			args.TxTypeHandler = &testscommon.TxTypeHandlerMock{
				ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return tc.kind, tc.kind, false
				},
			}
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
					reads++
					return nil, readErr
				},
				SaveAccountCalled: func(vmcommon.AccountHandler) error {
					writes++
					return nil
				},
			}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			tx := &transaction.Transaction{SndAddr: []byte("payer"), RcvAddr: []byte("recipient"), Value: big.NewInt(0), GasLimit: 100, GasPrice: 1, Nonce: 1}
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{GasProvided: 80, CallType: vmData.DirectCall}}
			postPayment, charged := big.NewInt(900), big.NewInt(100)
			err = sc.finishNativeHolderDecisionOriginal(tx, nil, input, nil, tc.output, NewFailureContext(), postPayment, charged, func() error {
				completes++
				return nil
			})
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.reads, reads)
			require.Zero(t, writes)
			require.Zero(t, completes)
			require.Equal(t, big.NewInt(900), postPayment)
			require.Equal(t, big.NewInt(100), charged)
			if tc.output != nil {
				require.Empty(t, tc.output.Logs)
				require.Empty(t, tc.output.OutputAccounts)
			}
		})
	}
}
