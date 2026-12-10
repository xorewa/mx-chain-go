package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
)

// Construction C of DEFECTS item 25 (owner decision 80: "Approve C as a
// conditional engineering direction, not as acceptance. Keep the
// receipt-transport decision open."). The lease authenticates the original it
// is given, at execution, and does not consult the interception's receipt.
func TestQualSP238TheLeaseAuthenticatesTheOriginalItselfWithAndWithoutAReceipt(t *testing.T) {
	enter := func(w *closingLeaseWorld, validation any) (bool, vmcommon.ReturnCode, error) {
		entered := false
		code, err := w.candidate.WithDRWANativeCall(w.tx, validation, w.store, w.runtime, func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
			entered = true
			return vmcommon.Ok, nil
		})
		return entered, code, err
	}
	t.Run("the same original is admitted with its receipt and with none", func(t *testing.T) {
		for _, held := range []bool{true, false} {
			w := newClosingLeaseWorld(t, "issue@01")
			var validation any
			if held {
				validation = w.receipt
			}
			entered, code, err := enter(w, validation)
			require.NoError(t, err, "receipt held: %v", held)
			require.Equal(t, vmcommon.Ok, code)
			require.True(t, entered, "receipt held: %v", held)
		}
	})
	t.Run("a receipt does not admit an original whose signature fails", func(t *testing.T) {
		w := newClosingLeaseWorld(t, "issue@01")
		w.tx.Signature = append([]byte{}, w.tx.Signature...)
		w.tx.Signature[len(w.tx.Signature)-1] ^= 1
		entered, code, err := enter(w, w.receipt)
		require.False(t, entered)
		require.Equal(t, vmcommon.UserError, code)
		require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	})
	// See TestQualSP223RelayedOriginalIsRefusedBeforeTheNodeSourceCheck for relayed originals.
	t.Run("a node whose own source lacks a provider faults a direct original", func(t *testing.T) {
		// A fault of the node, not a property of the transaction: the fatal
		// class. NOT REFUSED AT CONSTRUCTION TODAY - see NOTES of this row.
		w := newClosingLeaseWorld(t, "issue@01")
		w.candidate.native.source.VersionChecker = nil
		entered, code, err := enter(w, w.receipt)
		require.False(t, entered)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, nativeValidation.ErrLeaseOriginalSourceIncomplete)
	})
}
