package transaction

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are ordinary detached accounting components. Intermediate transaction
// handlers are observers only; no original transaction is admitted/published.
func TestDep2StandardRelayedFailureAccounting(t *testing.T) {
	sender, relayer := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	failure := errors.New("ordinary accounting unavailable")
	user := &transaction.Transaction{SndAddr: sender, Value: big.NewInt(7), GasLimit: 10, GasPrice: 2}
	original := &transaction.Transaction{SndAddr: relayer, Value: big.NewInt(7)}
	hash := []byte("ordinary accounting")
	for _, mode := range []string{"account read", "output callback", "credit", "invalid transaction callback", "save", "legacy remote sender"} {
		t.Run(mode, func(t *testing.T) {
			base := createMockBaseTxProcessor()
			base.shardCoordinator = &mock.CoordinatorStub{ComputeIdCalled: func(addr []byte) uint32 {
				if mode == "legacy remote sender" && bytes.Equal(addr, sender) {
					return 1
				}
				return 0
			}}
			base.economicsFee = &economicsmocks.EconomicsHandlerMock{
				ComputeFeeForProcessingCalled: func(_ data.TransactionWithFeeHandler, gas uint64) *big.Int { return new(big.Int).SetUint64(gas * 2) },
				ComputeGasLimitCalled:         func(data.TransactionWithFeeHandler) uint64 { return 4 },
				ComputeMoveBalanceFeeCalled:   func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(5) },
			}
			credits, saves, outputs, fees, bad := 0, 0, 0, 0, 0
			a := &stateMock.UserAccountStub{Address: relayer, AddToBalanceCalled: func(v *big.Int) error {
				credits++
				require.Equal(t, big.NewInt(7), v)
				if mode == "credit" {
					return failure
				}
				return nil
			}}
			base.accounts = &stateMock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, relayer, addr)
				if mode == "account read" {
					return nil, failure
				}
				return a, nil
			}, SaveAccountCalled: func(acc vmcommon.AccountHandler) error {
				saves++
				require.Same(t, a, acc)
				if mode == "save" {
					return failure
				}
				return nil
			}}
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixRelayedBaseCostFlag, common.AddFailedRelayedTxToInvalidMBsFlag)
			expectedFee := int64(17)
			if mode == "legacy remote sender" {
				flags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
				expectedFee = 12
			}
			p := &txProcessor{baseTxProcessor: base, enableEpochsHandler: flags,
				scrForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, key []byte) error {
					outputs++
					require.Equal(t, hash, key)
					require.Len(t, txs, 1)
					r := txs[0].(*smartContractResult.SmartContractResult)
					require.Equal(t, big.NewInt(7), r.Value)
					require.Equal(t, relayer, r.RcvAddr)
					require.Equal(t, []byte("ordinary refusal"), r.ReturnMessage)
					if mode == "output callback" {
						return failure
					}
					return nil
				}},
				txFeeHandler: &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(cost, dev *big.Int, key []byte) {
					fees++
					require.Equal(t, big.NewInt(expectedFee), cost)
					require.Zero(t, dev.Sign())
					require.Equal(t, hash, key)
				}},
				badTxForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(v []data.TransactionHandler, key []byte) error {
					bad++
					require.Equal(t, hash, key)
					require.Equal(t, []data.TransactionHandler{original}, v)
					if mode == "invalid transaction callback" {
						return failure
					}
					return nil
				}},
			}
			err := p.executeFailedRelayedUserTx(user, relayer, big.NewInt(7), 0, original, hash, "ordinary refusal")
			if mode == "legacy remote sender" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, failure)
			}
			switch mode {
			case "account read":
				require.Zero(t, outputs+fees+credits+bad+saves)
			case "output callback":
				require.Equal(t, 1, outputs)
				require.Zero(t, fees+credits+bad+saves)
			case "credit":
				require.Equal(t, 1, outputs)
				require.Equal(t, 1, fees)
				require.Equal(t, 1, credits)
				require.Zero(t, bad+saves)
			case "invalid transaction callback":
				require.Equal(t, 1, bad)
				require.Equal(t, 1, credits)
				require.Zero(t, saves)
			case "save":
				require.Equal(t, 1, bad)
				require.Equal(t, 1, credits)
				require.Equal(t, 1, saves)
			default:
				require.Equal(t, 1, outputs)
				require.Equal(t, 1, fees)
				require.Equal(t, 1, credits)
				require.Zero(t, bad)
				require.Equal(t, 1, saves)
			}
		})
	}
}

func TestDep2StandardMoveBalanceOutputFailures(t *testing.T) {
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	failure := errors.New("ordinary output unavailable")
	for _, mode := range []string{"insufficient value", "destination credit", "hash", "receipt"} {
		t.Run(mode, func(t *testing.T) {
			balance := int64(20)
			if mode == "insufficient value" {
				balance = 6
			}
			snd := dep2StdAccount(t, sender, balance)
			creditCalls, saves, receipts, fees := 0, 0, 0, 0
			dst := &stateMock.UserAccountStub{Address: receiver, AddToBalanceCalled: func(v *big.Int) error {
				creditCalls++
				require.Equal(t, big.NewInt(7), v)
				if mode == "destination credit" {
					return failure
				}
				return nil
			}}
			tx := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(7), GasLimit: 10, GasPrice: 1}
			base := createMockBaseTxProcessor()
			base.economicsFee = &economicsmocks.EconomicsHandlerMock{ComputeMoveBalanceFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(3) }, ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(10) }}
			base.scProcessor = &testscommon.SCProcessorMock{IsPayableCalled: func(a, b []byte) (bool, error) {
				require.Equal(t, sender, a)
				require.Equal(t, receiver, b)
				return true, nil
			}}
			base.accounts = &stateMock.AccountsStub{SaveAccountCalled: func(vmcommon.AccountHandler) error { saves++; return nil }}
			base.marshalizer = &mock.MarshalizerMock{Fail: mode == "hash"}
			p := &txProcessor{baseTxProcessor: base, enableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag),
				receiptForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
					receipts++
					r := txs[0].(*receipt.Receipt)
					require.Equal(t, big.NewInt(7), r.Value)
					require.Equal(t, sender, r.SndAddr)
					return failure
				}},
				txFeeHandler: &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) { fees++ }}}
			err := p.processMoveBalance(tx, snd, dst, process.MoveBalance, nil, false)
			require.Error(t, err)
			require.Zero(t, fees)
			switch mode {
			case "insufficient value":
				require.Zero(t, creditCalls+receipts)
				require.Equal(t, 1, saves)
				require.Equal(t, big.NewInt(3), snd.GetBalance())
			case "destination credit":
				require.ErrorIs(t, err, failure)
				require.Equal(t, 1, creditCalls)
				require.Zero(t, receipts)
				require.Equal(t, 2, saves)
			case "hash":
				require.Equal(t, 1, creditCalls)
				require.Zero(t, receipts)
				require.Equal(t, 3, saves)
			case "receipt":
				require.ErrorIs(t, err, failure)
				require.Equal(t, 1, receipts)
				require.Equal(t, 3, saves)
			}
			require.Equal(t, uint64(1), snd.GetNonce())
		})
	}
}

func TestDep2StandardDestinationCreditError(t *testing.T) {
	failure := errors.New("ordinary credit unavailable")
	base := createMockBaseTxProcessor()
	saves := 0
	base.accounts = &stateMock.AccountsStub{SaveAccountCalled: func(vmcommon.AccountHandler) error { saves++; return nil }}
	p := &txProcessor{baseTxProcessor: base}
	require.NoError(t, p.addFeeAndValueToDest(nil, big.NewInt(7), big.NewInt(3)))
	require.Zero(t, saves)
	for failAt := 1; failAt <= 2; failAt++ {
		calls := 0
		a := &stateMock.UserAccountStub{AddToBalanceCalled: func(v *big.Int) error {
			calls++
			if calls == 1 {
				require.Equal(t, big.NewInt(7), v)
			} else {
				require.Equal(t, big.NewInt(3), v)
			}
			if calls == failAt {
				return failure
			}
			return nil
		}}
		require.ErrorIs(t, p.addFeeAndValueToDest(a, big.NewInt(7), big.NewInt(3)), failure)
		require.Equal(t, failAt, calls)
		require.Zero(t, saves)
	}
}
