package transaction

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func dep2StdAccount(t *testing.T, addr []byte, balance int64) state.UserAccountHandler {
	a, err := accounts.NewUserAccount(addr, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
	require.NoError(t, err)
	require.NoError(t, a.AddToBalance(big.NewInt(balance)))
	return a
}

func TestDep2StandardFailedTransferReceiptErrors(t *testing.T) {
	sender := bytes.Repeat([]byte{1}, 32)
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: bytes.Repeat([]byte{2}, 32), Value: big.NewInt(20)}
	failure := errors.New("ordinary accounting service unavailable")
	for _, mode := range []string{"no sender", "no fee funds", "hash", "bad transaction storage", "receipt storage", "account storage", "recorded"} {
		t.Run(mode, func(t *testing.T) {
			balance := int64(10)
			if mode == "no fee funds" {
				balance = 1
			}
			a := dep2StdAccount(t, sender, balance)
			base := createMockBaseTxProcessor()
			base.economicsFee = &economicsmocks.EconomicsHandlerMock{ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(3) }}
			base.marshalizer = &mock.MarshalizerMock{Fail: mode == "hash"}
			bad, receipts, fees, saves := 0, 0, 0, 0
			base.accounts = &stateMock.AccountsStub{SaveAccountCalled: func(a1 vmcommon.AccountHandler) error {
				require.Same(t, a, a1)
				saves++
				if mode == "account storage" {
					return failure
				}
				return nil
			}}
			p := &txProcessor{baseTxProcessor: base,
				badTxForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
					bad++
					require.Equal(t, []data.TransactionHandler{tx}, txs)
					if mode == "bad transaction storage" {
						return failure
					}
					return nil
				}},
				receiptForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, hash []byte) error {
					receipts++
					require.Len(t, txs, 1)
					r := txs[0].(*receipt.Receipt)
					require.Equal(t, big.NewInt(3), r.Value)
					require.Equal(t, sender, r.SndAddr)
					require.Equal(t, hash, r.TxHash)
					require.Equal(t, []byte(process.ErrInsufficientFunds.Error()), r.Data)
					if mode == "receipt storage" {
						return failure
					}
					return nil
				}},
				txFeeHandler: &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(cost, dev *big.Int, _ []byte) {
					fees++
					require.Equal(t, big.NewInt(3), cost)
					require.Zero(t, dev.Sign())
				}},
			}
			if mode == "no sender" {
				require.NoError(t, p.executingFailedTransaction(tx, nil, nil, process.ErrInsufficientFunds))
				require.Zero(t, bad+receipts+fees+saves)
				return
			}
			err := p.executingFailedTransaction(tx, a, nil, process.ErrInsufficientFunds)
			switch mode {
			case "no fee funds":
				require.Error(t, err)
				require.Equal(t, big.NewInt(balance), a.GetBalance())
				require.Zero(t, a.GetNonce())
				require.Zero(t, bad+receipts+fees+saves)
			case "hash":
				require.Error(t, err)
				require.Zero(t, bad+receipts+fees+saves)
			case "bad transaction storage":
				require.ErrorIs(t, err, failure)
				require.Equal(t, 1, bad)
				require.Zero(t, receipts+fees+saves)
			case "receipt storage":
				require.ErrorIs(t, err, failure)
				require.Equal(t, 1, bad)
				require.Equal(t, 1, receipts)
				require.Zero(t, fees+saves)
			default:
				if mode == "account storage" {
					require.ErrorIs(t, err, failure)
				} else {
					require.ErrorIs(t, err, process.ErrFailedTransaction)
				}
				require.Equal(t, 1, bad)
				require.Equal(t, 1, receipts)
				require.Equal(t, 1, fees)
				require.Equal(t, 1, saves)
			}
			if mode != "no fee funds" {
				require.Equal(t, big.NewInt(balance-3), a.GetBalance())
			}
			if mode != "no fee funds" && mode != "hash" {
				require.Equal(t, uint64(1), a.GetNonce())
			}
		})
	}
}

// The detached relayed-accounting component tests only ordinary balance,
// fee and storage failures, without constructing or authenticating a relay.
func TestDep2StandardRelayedAccountingFailures(t *testing.T) {
	addr := bytes.Repeat([]byte{1}, 32)
	tx := &transaction.Transaction{SndAddr: addr, Value: big.NewInt(5), GasLimit: 10, GasPrice: 1}
	failure := errors.New("ordinary relayer storage unavailable")
	for _, tc := range []struct {
		name               string
		balance, want      int64
		hashFail, saveFail bool
	}{
		{"value unavailable", 4, 4, false, false},
		{"fee unavailable", 6, 1, false, false},
		{"hash unavailable", 20, 20, true, false},
		{"save unavailable", 20, 12, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := dep2StdAccount(t, addr, tc.balance)
			base := createMockBaseTxProcessor()
			base.marshalizer = &mock.MarshalizerMock{Fail: tc.hashFail}
			saves, fees := 0, 0
			base.accounts = &stateMock.AccountsStub{SaveAccountCalled: func(vmcommon.AccountHandler) error { saves++; return failure }}
			p := &txProcessor{baseTxProcessor: base, txFeeHandler: &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) { fees++ }}}
			got, err := p.processTxAtRelayer(a, big.NewInt(3), big.NewInt(1), tx, big.NewInt(5))
			require.Error(t, err)
			require.Nil(t, got)
			require.Equal(t, big.NewInt(tc.want), a.GetBalance())
			require.Zero(t, fees)
			if tc.saveFail {
				require.ErrorIs(t, err, failure)
				require.Equal(t, 1, saves)
				require.Equal(t, uint64(1), a.GetNonce())
			} else {
				require.Zero(t, saves)
				require.Zero(t, a.GetNonce())
			}
		})
	}
}

func TestDep2StandardInnerFeeRemovalFailures(t *testing.T) {
	addr := bytes.Repeat([]byte{1}, 32)
	tx := &transaction.Transaction{SndAddr: addr, RcvAddr: addr, Value: big.NewInt(5), GasLimit: 10}
	failure := errors.New("ordinary account service unavailable")
	for _, tc := range []struct {
		name                        string
		balance, want               int64
		loadFail, logFail, saveFail bool
	}{
		{"load unavailable", 20, 20, true, false, false},
		{"value unavailable", 4, 4, false, false, false},
		{"fee unavailable", 6, 1, false, false, false},
		{"log unavailable", 20, 12, false, true, false},
		{"save unavailable", 20, 12, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := dep2StdAccount(t, addr, tc.balance)
			base := createMockBaseTxProcessor()
			base.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			base.economicsFee = &economicsmocks.EconomicsHandlerMock{ComputeFeeForProcessingCalled: func(data.TransactionWithFeeHandler, uint64) *big.Int { return big.NewInt(3) }}
			saves, logs := 0, 0
			base.accounts = &stateMock.AccountsStub{LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) {
				if tc.loadFail {
					return nil, failure
				}
				return a, nil
			}, SaveAccountCalled: func(vmcommon.AccountHandler) error { saves++; return failure }}
			p := &txProcessor{baseTxProcessor: base, enableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.RelayedNonceFixFlag),
				txLogsProcessor: &mock.TxLogsProcessorStub{SaveLogCalled: func(hash []byte, tx1 data.TransactionHandler, entries []*vmcommon.LogEntry) error {
					logs++
					require.Equal(t, []byte("ordinary"), hash)
					require.Same(t, tx, tx1)
					require.Len(t, entries, 1)
					if tc.logFail {
						return failure
					}
					return nil
				}}}
			err := p.removeValueAndConsumedFeeFromUser(tx, big.NewInt(5), []byte("ordinary"), tx, process.ErrHigherNonceInTransaction)
			require.Error(t, err)
			require.Equal(t, big.NewInt(tc.want), a.GetBalance())
			require.Zero(t, a.GetNonce())
			if tc.loadFail || tc.logFail || tc.saveFail {
				require.ErrorIs(t, err, failure)
			}
			if tc.logFail || tc.saveFail {
				require.Equal(t, 1, logs)
			} else {
				require.Zero(t, logs)
			}
			if tc.saveFail {
				require.Equal(t, 1, saves)
			} else {
				require.Zero(t, saves)
			}
		})
	}
}
