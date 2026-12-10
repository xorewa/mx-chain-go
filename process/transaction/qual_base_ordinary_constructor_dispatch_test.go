package transaction_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The fixture reports the construction capability and observes the ordinary
// dispatch path. It never selects an original DRWA operation or supplies an
// authenticated owner, and the native built-in delegate has no effects.
type baseOrdinaryDispatchObserver struct {
	*testscommon.SCProcessorMock
	configured bool
	queries    int
	calls      []string
}

func (p *baseOrdinaryDispatchObserver) DRWAOriginalSelectorsConfigured() bool {
	p.queries++
	return p.configured
}

func (p *baseOrdinaryDispatchObserver) SelectDRWAHolderDecisionOriginal(*transaction.Transaction) bool {
	p.calls = append(p.calls, "decision")
	return false
}

func (p *baseOrdinaryDispatchObserver) SelectDRWADirectHolderOriginal(*transaction.Transaction) bool {
	p.calls = append(p.calls, "value")
	return false
}

func TestQualBaseOrdinaryConstructorDispatchPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured bool
		want       []string
	}{
		{"ordinary selectors absent", false, []string{"builtin", "builtin"}},
		{"ordinary selectors configured", true, []string{"decision", "value", "builtin", "decision", "value", "builtin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adb := integrationtests.CreateInMemoryShardAccountsDB()
			tx := &transaction.Transaction{
				SndAddr: bytes.Repeat([]byte{1}, 32),
				RcvAddr: bytes.Repeat([]byte{2}, 32),
				Value:   big.NewInt(45), GasPrice: 1, GasLimit: 1,
				Data: []byte("ESDTTransfer@544f4b454e2d313233343536@01"),
			}
			sender, err := adb.LoadAccount(tx.SndAddr)
			require.NoError(t, err)
			require.NoError(t, sender.(state.UserAccountHandler).AddToBalance(big.NewInt(46)))
			require.NoError(t, adb.SaveAccount(sender))
			receiver, err := adb.LoadAccount(tx.RcvAddr)
			require.NoError(t, err)
			require.NoError(t, adb.SaveAccount(receiver))
			root, err := adb.Commit()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := adb.JournalLen()

			observer := &baseOrdinaryDispatchObserver{
				configured:      tc.configured,
				SCProcessorMock: &testscommon.SCProcessorMock{},
			}
			observer.ExecuteBuiltInFunctionCalled = func(got data.TransactionHandler, s, d state.UserAccountHandler) (vmcommon.ReturnCode, error) {
				require.Same(t, tx, got)
				require.Equal(t, tx.SndAddr, s.AddressBytes())
				require.Equal(t, tx.RcvAddr, d.AddressBytes())
				observer.calls = append(observer.calls, "builtin")
				return vmcommon.Ok, nil
			}

			args := createArgsForTxProcessor()
			args.Accounts = adb
			args.ScProcessor = observer
			args.TxTypeHandler = &testscommon.TxTypeHandlerMock{
				ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
				},
			}
			processor, err := txproc.NewTxProcessor(args)
			require.NoError(t, err)
			require.Equal(t, 1, observer.queries)
			for i := 0; i < 2; i++ {
				code, err := processor.ProcessTransaction(tx)
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
				after, err := adb.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, adb.JournalLen())
			}
			require.Equal(t, tc.want, observer.calls)
			require.Equal(t, 1, observer.queries)
			from, err := adb.GetExistingAccount(tx.SndAddr)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(46), from.(state.UserAccountHandler).GetBalance())
			require.Zero(t, from.GetNonce())
			to, err := adb.GetExistingAccount(tx.RcvAddr)
			require.NoError(t, err)
			require.Zero(t, to.(state.UserAccountHandler).GetBalance().Sign())
		})
	}
}
