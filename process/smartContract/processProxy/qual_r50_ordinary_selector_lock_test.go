package processProxy

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	epochNotifierMock "github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/guardianMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Synthetic binding marker only: no owner effect or successful execution.
type r50SyntheticSelectorOwner struct {
	scrCommon.DRWADirectHolderOwner
}

func (o *r50SyntheticSelectorOwner) IsInterfaceNil() bool { return o == nil }
func (o *r50SyntheticSelectorOwner) SelectOriginal(*transaction.Transaction) bool {
	return false
}

// Each recorded dispatch below forwards to the actual proxy method, which
// acquires exactly one mutRc.RLock through getProcessor. The capability query
// is separately tested with mutRc held exclusively.
type r50CountedSelectorProxy struct {
	*scProcessorProxy
	calls   []string
	queries int
}

func (p *r50CountedSelectorProxy) DRWAOriginalSelectorsConfigured() bool {
	p.queries++
	return p.scProcessorProxy.DRWAOriginalSelectorsConfigured()
}
func (p *r50CountedSelectorProxy) SelectDRWAHolderDecisionOriginal(tx *transaction.Transaction) bool {
	p.calls = append(p.calls, "decision")
	return p.scProcessorProxy.SelectDRWAHolderDecisionOriginal(tx)
}
func (p *r50CountedSelectorProxy) SelectDRWADirectHolderOriginal(tx *transaction.Transaction) bool {
	p.calls = append(p.calls, "value")
	return p.scProcessorProxy.SelectDRWADirectHolderOriginal(tx)
}
func (p *r50CountedSelectorProxy) ExecuteBuiltInFunction(tx data.TransactionHandler, src, dst state.UserAccountHandler) (vmcommon.ReturnCode, error) {
	p.calls = append(p.calls, "builtin")
	return p.scProcessorProxy.ExecuteBuiltInFunction(tx, src, dst)
}

func TestQualR50OriginalSelectorCapabilityIsImmutableAndLockFree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner scrCommon.DRWADirectHolderOwner
		want  bool
	}{
		{"absent", nil, false},
		{"typed nil", (*r50SyntheticSelectorOwner)(nil), false},
		{"configured synthetic", &r50SyntheticSelectorOwner{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.DRWADirectHolderOwner = tc.owner
			args.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
				IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
					return flag == common.SCProcessorV2Flag && epoch == 1
				},
			}
			p, err := NewSmartContractProcessorProxy(args, &epochNotifierMock.EpochNotifierStub{})
			require.NoError(t, err)

			for _, epoch := range []uint32{0, 1, 0} {
				p.EpochConfirmed(epoch, 0)
				p.mutRc.Lock()
				done := make(chan bool, 1)
				go func() { done <- p.DRWAOriginalSelectorsConfigured() }()
				select {
				case got := <-done:
					p.mutRc.Unlock()
					require.Equal(t, tc.want, got)
				case <-time.After(2 * time.Second):
					p.mutRc.Unlock()
					<-done
					t.Fatal("construction capability waited for the epoch processor lock")
				}
			}
		})
	}
}

func TestQualR50OrdinaryBuiltinSelectorLockCountMatchesUpstream(t *testing.T) {
	for _, tc := range []struct {
		name        string
		upstream    bool
		owner       scrCommon.DRWADirectHolderOwner
		wantCalls   []string
		wantQueries int
	}{
		{"upstream interface", true, nil, []string{"builtin", "builtin"}, 0},
		{"ordinary proxy", false, nil, []string{"builtin", "builtin"}, 1},
		{"typed nil ordinary proxy", false, (*r50SyntheticSelectorOwner)(nil), []string{"builtin", "builtin"}, 1},
		{"configured proxy retains selection order", false, &r50SyntheticSelectorOwner{}, []string{"decision", "value", "builtin", "decision", "value", "builtin"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			args.DRWADirectHolderOwner = tc.owner
			p, err := NewSmartContractProcessorProxy(args, &epochNotifierMock.EpochNotifierStub{})
			require.NoError(t, err)
			tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), Value: big.NewInt(45), GasPrice: 1, GasLimit: 1, Data: []byte("ESDTTransfer@544f4b454e2d313233343536@01")}
			src, err := accounts.NewUserAccount(tx.SndAddr, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
			require.NoError(t, err)
			dst, err := accounts.NewUserAccount(tx.RcvAddr, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
			require.NoError(t, err)
			require.NoError(t, src.AddToBalance(big.NewInt(46)))
			executions := 0
			delegate := &testscommon.SCProcessorMock{ExecuteBuiltInFunctionCalled: func(got data.TransactionHandler, s, d state.UserAccountHandler) (vmcommon.ReturnCode, error) {
				require.Same(t, tx, got)
				require.Same(t, src, s)
				require.Same(t, dst, d)
				executions++
				return vmcommon.Ok, nil
			}}
			// Use the real proxy's dispatch and mutex, replacing only its
			// operation delegate with an ordinary no-effect fixture.
			owner := &r24RefusingNativeOwner{SCProcessorMock: delegate, t: t, original: tx, calls: map[string]int{}}
			p.processor = owner
			counted := &r50CountedSelectorProxy{scProcessorProxy: p}
			var sc process.SmartContractProcessor = counted
			if tc.upstream {
				// Hide the DRWA-only interfaces as in upstream. All
				// ordinary calls still go through the same real proxy.
				sc = struct{ process.SmartContractProcessor }{counted}
			}
			saves := 0
			adb := &stateMock.AccountsStub{
				LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
					if bytes.Equal(address, tx.SndAddr) {
						return src, nil
					}
					require.Equal(t, tx.RcvAddr, address)
					return dst, nil
				},
				SaveAccountCalled: func(vmcommon.AccountHandler) error { saves++; return nil },
			}
			proc, err := nativeTx.NewTxProcessor(nativeTx.ArgsNewTxProcessor{
				Accounts: adb, Hasher: args.Hasher, PubkeyConv: args.PubkeyConv,
				Marshalizer: args.Marshalizer, SignMarshalizer: args.Marshalizer,
				ShardCoordinator: mock.NewOneShardCoordinatorMock(), ScProcessor: sc,
				TxFeeHandler: args.TxFeeHandler, EconomicsFee: args.EconomicsFee,
				TxTypeHandler: &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
				}},
				ReceiptForwarder: &mock.IntermediateTransactionHandlerMock{},
				BadTxForwarder:   args.BadTxForwarder, ArgsParser: args.ArgsParser, ScrForwarder: args.ScrForwarder,
				EnableRoundsHandler: args.EnableRoundsHandler,
				EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.FixRelayedBaseCostFlag),
				TxVersionChecker:    &testscommon.TxVersionCheckerStub{}, GuardianChecker: &guardianMocks.GuardedAccountHandlerStub{},
				TxLogsProcessor: args.TxLogsProcessor,
			})
			require.NoError(t, err)
			for i := 0; i < 2; i++ {
				code, e := proc.ProcessTransaction(tx)
				require.NoError(t, e)
				require.Equal(t, vmcommon.Ok, code)
			}
			require.Equal(t, tc.wantCalls, counted.calls)
			require.Equal(t, tc.wantQueries, counted.queries)
			require.Equal(t, 2, executions)
			require.Zero(t, saves)
			require.Equal(t, big.NewInt(46), src.GetBalance())
			require.Zero(t, src.GetNonce())
			require.Zero(t, dst.GetBalance().Sign())
			if len(tc.wantCalls) == 2 {
				require.Empty(t, owner.calls)
			} else {
				require.Equal(t, map[string]int{"decision-select": 2, "value-select": 2}, owner.calls)
			}
		})
	}
}
