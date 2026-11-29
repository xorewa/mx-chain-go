package drwa

import (
	"bytes"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// Refusals of the native call lease of an original transaction: the lease
// verifies exactly the original transaction it was opened for, binds exactly
// the call the native preparation makes of it, and is worth nothing once its
// operation, its candidate or its header evaluation is no longer the one it
// was opened under. One refusal fails the owning operation, so every case
// opens its own lease.

// open runs body under a fresh lease of the world's original transaction.
func (w *closingLeaseWorld) open(body func(lease *registrationNativeLease) error) (entered bool, code vmcommon.ReturnCode, err error) {
	code, err = w.candidate.WithDRWANativeCall(w.tx, w.receipt, w.store, w.runtime, func(lease vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
		entered = true
		if e := body(lease.(*registrationNativeLease)); e != nil {
			return vmcommon.ExecutionFailed, e
		}
		return vmcommon.Ok, nil
	})
	return entered, code, err
}

func (w *closingLeaseWorld) target(t *testing.T) state.UserAccountHandler {
	account, err := w.store.LoadAccount(w.tx.RcvAddr)
	require.NoError(t, err)
	return account.(state.UserAccountHandler)
}

// input is the call the native preparation makes of the original.
func (w *closingLeaseWorld) input(t *testing.T) *vmcommon.ContractCallInput {
	function, arguments, err := w.parser.ParseCallData(string(w.tx.Data))
	require.NoError(t, err)
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(w.tx.SndAddr), CallValue: big.NewInt(0),
		CallType: vmData.DirectCall, GasPrice: w.tx.GasPrice, GasProvided: 1, Arguments: arguments,
		CurrentTxHash: bytes.Clone(w.hash), OriginalTxHash: bytes.Clone(w.hash), PrevTxHash: bytes.Clone(w.hash)},
		RecipientAddr: bytes.Clone(w.tx.RcvAddr), Function: function}
}

func TestQualClosingLeaseVerifiesOnlyItsOriginalTransaction(t *testing.T) {
	w := newClosingLeaseWorld(t, "")
	target := w.target(t)
	other, err := w.store.LoadAccount(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	copyOf := *w.tx
	sender, err := w.store.LoadAccount(w.tx.SndAddr)
	require.NoError(t, err)

	for label, verify := range map[string]func(l *registrationNativeLease) error{
		"a copy of the original":   func(l *registrationNativeLease) error { return l.VerifyTransaction(&copyOf, w.store, nil, target) },
		"another transaction type": func(l *registrationNativeLease) error { return l.VerifyTransaction(nil, w.store, nil, target) },
		"another account store": func(l *registrationNativeLease) error {
			return l.VerifyTransaction(w.tx, w.store.qualNativeStore, nil, target)
		},
		"no destination account": func(l *registrationNativeLease) error { return l.VerifyTransaction(w.tx, w.store, nil, nil) },
		"another destination account": func(l *registrationNativeLease) error {
			return l.VerifyTransaction(w.tx, w.store, nil, other.(state.UserAccountHandler))
		},
		"a sender account for a remote sender": func(l *registrationNativeLease) error {
			return l.VerifyTransaction(w.tx, w.store, sender.(state.UserAccountHandler), target)
		},
		"verified twice": func(l *registrationNativeLease) error {
			if e := l.VerifyTransaction(w.tx, w.store, nil, target); e != nil {
				return e
			}
			return l.VerifyTransaction(w.tx, w.store, nil, target)
		},
	} {
		var refusal error
		entered, code, outer := w.open(func(l *registrationNativeLease) error {
			refusal = verify(l)
			return refusal
		})
		require.True(t, entered, label)
		require.ErrorIs(t, refusal, vm.ErrDRWAExecution, label)
		require.ErrorIs(t, outer, vm.ErrDRWAExecution, label)
		require.Equal(t, vmcommon.ExecutionFailed, code, label)
	}

	// The exact original is verified, and then the exact call is bound, once.
	entered, code, err := w.open(func(l *registrationNativeLease) error {
		if e := l.VerifyTransaction(w.tx, w.store, nil, target); e != nil {
			return e
		}
		return l.BindCall(w.input(t))
	})
	require.True(t, entered)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.True(t, (*registrationNativeLease)(nil).IsInterfaceNil())
	require.ErrorIs(t, (*registrationNativeLease)(nil).VerifyTransaction(w.tx, w.store, nil, target), vm.ErrDRWAExecution)
	require.ErrorIs(t, (*registrationNativeLease)(nil).BindCall(w.input(t)), vm.ErrDRWAExecution)
}

func TestQualClosingLeaseBindsOnlyTheCallOfItsOriginal(t *testing.T) {
	w := newClosingLeaseWorld(t, "")
	target := w.target(t)
	otherHash := bytes.Repeat([]byte{7}, len(w.hash))
	cases := map[string]func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput{
		"no call":  func(*vmcommon.ContractCallInput) *vmcommon.ContractCallInput { return nil },
		"no value": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.CallValue = nil; return i },
		"an asynchronous call": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.CallType = vmData.AsynchronousCall
			return i
		},
		"a callback": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.CallType = vmData.AsynchronousCallBack
			return i
		},
		"a relayer": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.RelayerAddr = []byte{1}; return i },
		"a token transfer": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.ESDTTransfers = []*vmcommon.ESDTTransfer{{}}
			return i
		},
		"locked gas": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.GasLocked = 1; return i },
		"return after error": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.ReturnCallAfterError = true
			return i
		},
		"init allowed":   func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.AllowInitFunction = true; return i },
		"another caller": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.CallerAddr[0] ^= 1; return i },
		"another original caller": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.OriginalCallerAddr = []byte{1}
			return i
		},
		"another recipient":    func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.RecipientAddr[0] ^= 1; return i },
		"another value":        func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.CallValue = big.NewInt(1); return i },
		"another gas price":    func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.GasPrice++; return i },
		"a guardian":           func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.TxGuardian = []byte{1}; return i },
		"another current hash": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.CurrentTxHash = otherHash; return i },
		"another original hash": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.OriginalTxHash = otherHash
			return i
		},
		"another previous hash": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.PrevTxHash = otherHash; return i },
		"an asynchronous call identity": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.AsyncArguments = &vmcommon.AsyncArguments{CallID: []byte{1}}
			return i
		},
		"accumulated asynchronous gas": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.AsyncArguments = &vmcommon.AsyncArguments{GasAccumulated: 1}
			return i
		},
		"another function": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.Function = "other"; return i },
		"an argument less": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.Arguments = i.Arguments[:1]
			return i
		},
		"an argument more": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput {
			i.Arguments = append(i.Arguments, []byte{3})
			return i
		},
		"another argument": func(i *vmcommon.ContractCallInput) *vmcommon.ContractCallInput { i.Arguments[1] = []byte{9}; return i },
	}
	for label, change := range cases {
		var refusal error
		_, code, outer := w.open(func(l *registrationNativeLease) error {
			if e := l.VerifyTransaction(w.tx, w.store, nil, target); e != nil {
				t.Fatalf("%s: the original was not verified: %v", label, e)
			}
			refusal = l.BindCall(change(w.input(t)))
			return refusal
		})
		require.ErrorIs(t, refusal, vm.ErrDRWAExecution, label)
		require.ErrorIs(t, outer, vm.ErrDRWAExecution, label)
		require.Equal(t, vmcommon.ExecutionFailed, code, label)
	}
	// Empty asynchronous arguments are the native default of a direct call.
	_, code, err := w.open(func(l *registrationNativeLease) error {
		if e := l.VerifyTransaction(w.tx, w.store, nil, target); e != nil {
			return e
		}
		input := w.input(t)
		input.AsyncArguments = &vmcommon.AsyncArguments{}
		input.OriginalCallerAddr = bytes.Clone(w.tx.SndAddr)
		if e := l.BindCall(input); e != nil {
			return e
		}
		// A second call is not bound under the same lease.
		require.ErrorIs(t, l.BindCall(w.input(t)), vm.ErrDRWAExecution)
		return nil
	})
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "the refused second binding fails the operation")
	require.Equal(t, vmcommon.ExecutionFailed, code)

	// Before the original is verified nothing is bound.
	var refusal error
	_, _, _ = w.open(func(l *registrationNativeLease) error {
		refusal = l.BindCall(w.input(t))
		return refusal
	})
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)

	// Call data the native parser does not accept.
	odd := newClosingLeaseWorld(t, "control@1")
	_, _, _ = odd.open(func(l *registrationNativeLease) error {
		if e := l.VerifyTransaction(odd.tx, odd.store, nil, odd.target(t)); e != nil {
			return e
		}
		input := w.input(t)
		input.CurrentTxHash, input.OriginalTxHash, input.PrevTxHash = odd.hash, odd.hash, odd.hash
		input.CallerAddr = bytes.Clone(odd.tx.SndAddr)
		refusal = l.BindCall(input)
		return refusal
	})
	require.Error(t, refusal)
}

func TestQualClosingLeaseIsBoundToItsOperationCandidateAndHeader(t *testing.T) {
	// After its operation the lease is dead.
	w := newClosingLeaseWorld(t, "")
	target := w.target(t)
	var kept *registrationNativeLease
	_, _, err := w.open(func(l *registrationNativeLease) error { kept = l; return nil })
	require.NoError(t, err)
	require.ErrorIs(t, kept.VerifyTransaction(w.tx, w.store, nil, target), vm.ErrDRWAExecution)
	require.ErrorIs(t, kept.BindCall(w.input(t)), vm.ErrDRWAExecution)

	for label, disturb := range map[string]func(w *closingLeaseWorld) (restore func()){
		"the candidate's native binding was replaced": func(w *closingLeaseWorld) func() {
			binding := w.candidate.native
			replaced := *binding
			w.candidate.native = &replaced
			return func() { w.candidate.native = binding }
		},
		"the original transaction was changed after the lease was opened": func(w *closingLeaseWorld) func() {
			w.tx.Nonce++
			return func() { w.tx.Nonce-- }
		},
		"the header evaluation ended": func(w *closingLeaseWorld) func() {
			w.end()
			return func() {}
		},
		"the epoch changed the signing rule under the lease": func(w *closingLeaseWorld) func() {
			flags := w.candidate.native.source.EnableEpochsHandler
			before := flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag)
			confirm := flags.(interface{ EpochConfirmed(uint32, uint64) })
			for epoch := uint32(0); epoch < 64 && flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag) == before; epoch++ {
				confirm.EpochConfirmed(epoch, 0)
			}
			require.NotEqual(t, before, flags.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), "an epoch with the other signing rule exists")
			return func() {}
		},
	} {
		w = newClosingLeaseWorld(t, "")
		target = w.target(t)
		var refusal error
		entered, code, outer := w.open(func(l *registrationNativeLease) error {
			restore := disturb(w)
			defer restore()
			refusal = l.VerifyTransaction(w.tx, w.store, nil, target)
			return refusal
		})
		require.True(t, entered, label)
		require.Error(t, refusal, label)
		require.Error(t, outer, label)
		require.Equal(t, vmcommon.ExecutionFailed, code, label)
	}
}

func TestQualClosingNativeCallIsRefusedWhileTheCandidateIsNotUsable(t *testing.T) {
	// A view that is locked by another operation, or no longer the active one.
	// The registration name with two arguments (the form before owner decision
	// 59) and with three (the form in force): the outcome is the same, so no
	// refusal here is about the number of arguments.
	for _, data := range []string{"", "DRWARegisterToken@01@02", "DRWARegisterToken@01@02@03"} {
		w := newClosingLeaseWorld(t, data)
		parent := w.candidate.view.parent
		parent.mut.Lock()
		entered, code, err := w.open(func(*registrationNativeLease) error { return nil })
		parent.mut.Unlock()
		require.False(t, entered, data)
		require.Error(t, err, data)
		require.Equal(t, vmcommon.ExecutionFailed, code, data)

		active := parent.active
		parent.active = nil
		entered, code, err = w.open(func(*registrationNativeLease) error { return nil })
		parent.active = active
		require.False(t, entered, data)
		require.Error(t, err, data)
		require.Equal(t, vmcommon.ExecutionFailed, code, data)

		// Usable again: the same call is entered.
		entered, _, err = w.open(func(*registrationNativeLease) error { return nil })
		require.True(t, entered, data)
		require.NoError(t, err, data)
	}

	// A registration-named call that ends without success and registered
	// nothing: the operation ends with that outcome, and nothing is added.
	var code vmcommon.ReturnCode
	var err error
	for _, data := range []string{"DRWARegisterToken@01@02", "DRWARegisterToken@01@02@03"} {
		named := newClosingLeaseWorld(t, data)
		code, err = named.candidate.WithDRWANativeCall(named.tx, named.receipt, named.store, named.runtime,
			func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) { return vmcommon.UserError, nil })
		require.NoError(t, err, data)
		require.Equal(t, vmcommon.UserError, code, data)
		require.Empty(t, named.candidate.view.added, data)
	}

	// The reserved registration requests at the ESDT contract are denied
	// without a lease; with the view locked or inactive that denial is an
	// execution failure, not the ordinary "not executable".
	w := newClosingLeaseWorld(t, "")
	reserved := &nativeTx.Transaction{Value: big.NewInt(0), SndAddr: w.tx.SndAddr, RcvAddr: vm.ESDTSCAddress, Data: []byte("DRWARegisterToken@01@02")}
	deny := func() (vmcommon.ReturnCode, error) {
		return w.candidate.WithDRWANativeCall(reserved, w.receipt, w.store, w.runtime, func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
			t.Fatal("a reserved registration request opens no lease")
			return vmcommon.Ok, nil
		})
	}
	code, err = deny()
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Equal(t, vmcommon.UserError, code)
	// The three-argument form (owner decision 59) is denied the same way on
	// this node, which has no registration ingress: the denial is the absent
	// ingress, not the argument count.
	two := reserved.Data
	reserved.Data = []byte("DRWARegisterToken@01@02@03")
	code, err = deny()
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Equal(t, vmcommon.UserError, code)
	reserved.Data = two
	parent := w.candidate.view.parent
	parent.mut.Lock()
	code, err = deny()
	parent.mut.Unlock()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrExecutionBusy)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	active := parent.active
	parent.active = nil
	code, err = deny()
	parent.active = active
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.ExecutionFailed, code)

	// The account-protection read dependency of the same candidate.
	ran := false
	run := func() error { ran = true; return nil }
	require.NoError(t, w.candidate.WithDRWAAccountProtection(w.store, run))
	require.True(t, ran)
	ran = false
	require.ErrorIs(t, w.candidate.WithDRWAAccountProtection(w.store.qualNativeStore, run), errInvalidMetaContext, "another store")
	require.ErrorIs(t, w.candidate.WithDRWAAccountProtection(w.store, nil), errInvalidMetaContext, "nothing to run")
	require.ErrorIs(t, (*registrationCandidate)(nil).WithDRWAAccountProtection(w.store, run), errInvalidMetaContext)
	parent.mut.Lock()
	require.ErrorIs(t, w.candidate.WithDRWAAccountProtection(w.store, run), ErrExecutionBusy)
	parent.mut.Unlock()
	parent.active = nil
	require.ErrorIs(t, w.candidate.WithDRWAAccountProtection(w.store, run), errInvalidMetaContext, "not the active view")
	parent.active = active
	require.False(t, ran)
}
