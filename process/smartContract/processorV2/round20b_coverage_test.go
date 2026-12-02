package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This fixture substitutes the physical VM dependency, not the product
// authentication or lease owner. The processor is tested only for its
// accounting and propagation contract once the dependency admits a call.
type round20bAccountingToken struct{ fixture byte }

func (p *round20bAccountingToken) IsInterfaceNil() bool { return p == nil }

type round20bAccountingVM struct {
	*mock.VMExecutionHandlerStub
	t        *testing.T
	token    *round20bAccountingToken
	tx       data.TransactionHandler
	accounts state.AccountsAdapter
	output   *vmcommon.VMOutput
	input    *vmcommon.ContractCallInput
	records  []vm.DRWANativeAccounting
	writeErr error
}

func (p *round20bAccountingVM) DRWANativeCallConfigured() bool { return true }
func (p *round20bAccountingVM) WithDRWANativeCall(tx data.TransactionHandler, validation any, accounts state.AccountsAdapter, run func(vm.DRWANativeCallHandoff) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error) {
	require.Same(p.t, p.tx, tx)
	require.Same(p.t, p.accounts, accounts)
	require.Equal(p.t, "unit-test validation dependency", validation)
	return run(p.token)
}
func (p *round20bAccountingVM) ValidateDRWANativeTransaction(token vm.DRWANativeCallHandoff, tx data.TransactionHandler, accounts state.AccountsAdapter, _, _ state.UserAccountHandler) error {
	require.Same(p.t, p.token, token)
	require.Same(p.t, p.tx, tx)
	require.Same(p.t, p.accounts, accounts)
	return nil
}
func (p *round20bAccountingVM) BindDRWANativeCall(token vm.DRWANativeCallHandoff, input *vmcommon.ContractCallInput) error {
	require.Same(p.t, p.token, token)
	p.input = input
	return nil
}
func (p *round20bAccountingVM) RunSmartContractCallWithDRWA(input *vmcommon.ContractCallInput, token vm.DRWANativeCallHandoff) (*vmcommon.VMOutput, error) {
	require.Same(p.t, p.token, token)
	require.Same(p.t, p.input, input)
	return p.output, nil
}
func (p *round20bAccountingVM) DRWANativeAccountingEnabled(token vm.DRWANativeCallHandoff) bool {
	require.Same(p.t, p.token, token)
	return true
}
func (p *round20bAccountingVM) RecordDRWANativeAccounting(token vm.DRWANativeCallHandoff, a vm.DRWANativeAccounting) error {
	require.Same(p.t, p.token, token)
	p.records = append(p.records, a)
	return p.writeErr
}

func TestRound20bNativeAccountingSuccessAndRefusal(t *testing.T) {
	for _, tc := range []struct {
		name                                      string
		refused, reconciliationFault, writerFault bool
	}{
		{"successful fee and refund", false, false, false},
		{"success missing remote refund result", false, true, false},
		{"success journal unavailable", false, false, true},
		{"refused call fee", true, false, false},
		{"refused call inconsistent fee dependency", true, true, false},
		{"refused call journal unavailable", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := bytes.Repeat([]byte{1}, 32)
			destination := standardTokenContractAddress(2)
			hash := []byte("synthetic original")
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: destination, GasLimit: 100, GasPrice: 2, Value: big.NewInt(0), Data: []byte("unit")}
			snd, dst := createAccount(sender), createAccount(destination)
			require.NoError(t, snd.AddToBalance(big.NewInt(500)))
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20, GasRefund: big.NewInt(0)}
			if tc.refused {
				output.ReturnCode = vmcommon.UserError
				output.GasRemaining = 0
				output.ReturnMessage = "fixture refusal"
			}
			remote := !tc.refused && tc.reconciliationFault
			var localSender state.UserAccountHandler = snd
			if remote {
				localSender = nil
			}
			args := createMockSmartContractProcessorArguments()
			args.ShardCoordinator = &mock.CoordinatorStub{SelfIdCalled: func() uint32 { return 0 }, ComputeIdCalled: func(addr []byte) uint32 {
				if remote && bytes.Equal(addr, sender) {
					return 1
				}
				return 0
			}}
			reverted, saved := 0, 0
			args.AccountsDB = &stateMock.AccountsStub{
				RevertToSnapshotCalled: func(snapshot int) error { require.Equal(t, 7, snapshot); reverted++; return nil },
				LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
					if bytes.Equal(addr, sender) {
						return snd, nil
					}
					require.Equal(t, destination, addr)
					return dst, nil
				},
				SaveAccountCalled: func(a vmcommon.AccountHandler) error { saved++; return nil },
			}
			feeCalls := 0
			args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
				ComputeGasLimitCalled:       func(data.TransactionWithFeeHandler) uint64 { return 10 },
				ComputeMoveBalanceFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(20) },
				ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
					return core.SafeMul(tx.GetGasPrice(), gas)
				},
				ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
					feeCalls++
					if tc.refused && tc.reconciliationFault && feeCalls == 2 {
						return big.NewInt(201)
					}
					return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
				},
				DeveloperPercentageCalled: func() float64 { return 0 },
			}
			args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
				return process.SCInvoking, process.SCInvoking, false
			}}
			fees := postprocess.NewFeeAccumulator()
			args.TxFeeHandler = fees
			var logs []*vmcommon.LogEntry
			args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(gotHash []byte, gotTx data.TransactionHandler, gotLogs []*vmcommon.LogEntry) error {
				require.Equal(t, hash, gotHash)
				require.Same(t, tx, gotTx)
				logs = gotLogs
				return nil
			}}
			var refunded uint64
			args.GasHandler = &testscommon.GasHandlerStub{SetGasRefundedCalled: func(gas uint64, gotHash []byte) { require.Equal(t, hash, gotHash); refunded = gas }}
			physical := &round20bAccountingVM{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}, t: t, token: &round20bAccountingToken{1}, tx: tx, accounts: args.AccountsDB, output: output}
			dependencyErr := errors.New("fixture receipt journal unavailable")
			if tc.writerFault {
				physical.writeErr = dependencyErr
			}
			args.VmContainer = &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return physical, nil }}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			code, err := scrCommon.WithDRWANativeCall(args.VmContainer, args.WasmVMChangeLocker, args.AccountsDB, tx, "unit-test validation dependency", func(call *scrCommon.DRWANativeCall) (vmcommon.ReturnCode, error) {
				require.NoError(t, call.Begin(tx, args.AccountsDB, localSender, dst))
				input := &vmcommon.ContractCallInput{RecipientAddr: destination, Function: "unit"}
				require.NoError(t, call.Bind(input))
				actual, e := call.Run(input)
				require.NoError(t, e)
				require.Same(t, output, actual)
				if tc.refused {
					e = sc.processIfErrorWithAddedLogs(localSender, tx, &failureContext{txHash: hash, snapshot: 7, errorMessage: "fixture refusal", returnMessage: []byte("fixture refusal")}, call)
					if tc.writerFault {
						require.ErrorIs(t, e, dependencyErr)
					}
					return vmcommon.UserError, e
				}
				result, e := sc.finishSCExecution(nil, hash, tx, actual, 0, call)
				if tc.writerFault {
					require.Equal(t, vmcommon.ExecutionFailed, result)
					require.ErrorIs(t, e, dependencyErr)
				}
				return result, e
			})
			if tc.reconciliationFault || tc.writerFault {
				// A writer fault invalidates the native call; the wrapper
				// returns its fail-closed result rather than the writer error.
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				if tc.writerFault || !tc.refused {
					require.Equal(t, vmcommon.ExecutionFailed, code)
				} else {
					require.Equal(t, vmcommon.UserError, code)
				}
				if tc.reconciliationFault {
					require.Empty(t, physical.records)
				}
			} else {
				require.NoError(t, err)
				if tc.refused {
					require.Equal(t, vmcommon.UserError, code)
				} else {
					require.Equal(t, vmcommon.Ok, code)
				}
			}
			if !tc.reconciliationFault {
				require.Len(t, physical.records, 1)
				a := physical.records[0]
				require.Equal(t, hash, a.OriginalHash)
				require.Equal(t, tc.refused, a.Refused)
				if tc.refused {
					require.Equal(t, uint64(100), a.ChargedGas)
					require.Equal(t, big.NewInt(200), a.FeeAtomic)
					require.Equal(t, big.NewInt(0), a.RefundAtomic)
					require.Zero(t, a.RefundGas)
					require.False(t, a.NativeCompleted)
				} else {
					require.Equal(t, uint64(80), a.ChargedGas)
					require.Equal(t, uint64(20), a.RefundGas)
					require.Equal(t, big.NewInt(160), a.FeeAtomic)
					require.Equal(t, big.NewInt(40), a.RefundAtomic)
					require.Equal(t, sender, a.RefundBeneficiary)
					require.True(t, a.NativeCompleted)
					require.True(t, a.LocalRefund)
				}
			}
			if tc.refused {
				require.Equal(t, 1, reverted)
				require.Equal(t, 1, saved)
				require.Equal(t, big.NewInt(200), fees.GetAccumulatedFees())
				require.Len(t, logs, 1)
				require.Equal(t, []byte(signalError), logs[0].Identifier)
				require.Zero(t, refunded)
			} else {
				require.Zero(t, reverted)
				require.Len(t, logs, 1)
				require.Equal(t, []byte(completedTxEvent), logs[0].Identifier)
				require.Equal(t, [][]byte{hash}, logs[0].Topics)
				if tc.reconciliationFault || tc.writerFault {
					require.Zero(t, fees.GetAccumulatedFees().Sign())
					require.Zero(t, refunded)
				} else {
					require.Equal(t, big.NewInt(160), fees.GetAccumulatedFees())
					require.Equal(t, uint64(20), refunded)
				}
			}
			require.Equal(t, big.NewInt(500), snd.GetBalance())
		})
	}
}
