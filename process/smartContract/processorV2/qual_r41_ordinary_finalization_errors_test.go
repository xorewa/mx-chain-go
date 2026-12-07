package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary SC result finalization: a storage/forwarding failure must be
// returned to the ordinary caller. A noncritical log backend outage retains
// the upstream successful accounting behaviour. No DRWA call is installed.
func TestQualR41OrdinaryFinalizationBackendAvailability(t *testing.T) {
	unavailable := errors.New("fixture backend unavailable")
	for _, tc := range []struct {
		name                          string
		accounts, forwarding, logs    bool
		wantForward, wantLog, wantFee int
	}{
		{"reward account unavailable", true, false, false, 0, 0, 0},
		{"result forwarder unavailable", false, true, false, 1, 0, 0},
		{"noncritical log unavailable", false, false, true, 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.ArgsParser = smartContract.NewArgumentParser()
			dst := standardTokenContractAddress(2)
			args.ShardCoordinator = &mock.CoordinatorStub{
				SelfIdCalled:    func() uint32 { return 0 },
				ComputeIdCalled: func([]byte) uint32 { return 0 },
			}
			account := createAccount(dst)
			args.AccountsDB = &stateMock.AccountsStub{
				LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, dst, addr)
					if tc.accounts {
						return nil, unavailable
					}
					return account, nil
				},
				SaveAccountCalled: func(vmcommon.AccountHandler) error { return nil },
			}
			tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: dst,
				Value: big.NewInt(0), GasPrice: 3, GasLimit: 100, Data: []byte("ordinaryCall")}
			hash := []byte("ordinary fixture")
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 7}
			forward, logs, fees := 0, 0, 0
			args.ScrForwarder = &mock.IntermediateTransactionHandlerMock{
				AddIntermediateTransactionsCalled: func(_ []data.TransactionHandler, original []byte) error {
					require.Equal(t, hash, original)
					forward++
					if tc.forwarding {
						return unavailable
					}
					return nil
				},
			}
			args.TxLogsProcessor = &mock.TxLogsProcessorStub{
				SaveLogCalled: func(original []byte, got data.TransactionHandler, _ []*vmcommon.LogEntry) error {
					require.Equal(t, hash, original)
					require.Same(t, tx, got)
					logs++
					if tc.logs {
						return unavailable
					}
					return nil
				},
			}
			args.TxFeeHandler = &mock.FeeAccumulatorStub{
				ProcessTransactionFeeCalled: func(cost, devFee *big.Int, original []byte) {
					require.Equal(t, hash, original)
					require.Equal(t, big.NewInt(279), cost)
					require.Zero(t, devFee.Sign())
					fees++
				},
			}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			code, err := sc.finishSCExecution(nil, hash, tx, output, 0)
			if tc.accounts || tc.forwarding {
				require.ErrorIs(t, err, unavailable)
			} else {
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
			}
			require.Equal(t, tc.wantForward, forward)
			require.Equal(t, tc.wantLog, logs)
			require.Equal(t, tc.wantFee, fees)
		})
	}
}
