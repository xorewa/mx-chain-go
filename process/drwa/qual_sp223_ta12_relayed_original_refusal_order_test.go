package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-23, audit finding TA-SP2-23-1-2, mutant M25r: the relayed-original
// refusal of WithDRWANativeCall (registrationCandidate.go, "No relay/SCR/
// callback positive is inferred from a selected sender address"). Owner
// decision 70 keeps the refusal of relayed submissions; DEFECTS 24a makes a
// relayed original a failed transaction at its destination, never a
// processing error of its miniblock. That refusal is a property of the
// transaction and is given before the node's own source-completeness check:
// on a node whose validation source lacks a provider, a relayed original is
// still the not-executable denial, while a direct original is the node's
// fault. Without the guard, AuthenticateLeaseOriginal would refuse a relayed
// original only after that check, so on such a node the relayed original
// would become the fatal ErrDRWAExecution class.
func TestQualSP223RelayedOriginalIsRefusedBeforeTheNodeSourceCheck(t *testing.T) {
	enter := func(w *closingLeaseWorld) (bool, vmcommon.ReturnCode, error) {
		entered := false
		code, err := w.candidate.WithDRWANativeCall(w.tx, w.receipt, w.store, w.runtime, func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
			entered = true
			return vmcommon.Ok, nil
		})
		return entered, code, err
	}
	incomplete := func(w *closingLeaseWorld) {
		// The node's validation source without one provider. The entry's own
		// nil checks (marshalizer, hasher, arguments parser, epochs handler)
		// still pass; only the lease-authentication completeness fails.
		w.candidate.native.source.VersionChecker = nil
		require.ErrorIs(t, w.candidate.native.source.CheckCompleteForLeaseAuthentication(),
			nativeValidation.ErrLeaseOriginalSourceIncomplete)
	}
	refused := func(t *testing.T, w *closingLeaseWorld, what string) {
		t.Helper()
		rootBefore, err := w.store.RootHash()
		require.NoError(t, err)
		entered, code, err := enter(w)
		require.False(t, entered, what)
		require.Equal(t, vmcommon.UserError, code, what)
		require.ErrorIs(t, err, process.ErrTransactionNotExecutable, what)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, what)
		require.NotErrorIs(t, err, nativeValidation.ErrLeaseOriginalSourceIncomplete, what)
		rootAfter, err := w.store.RootHash()
		require.NoError(t, err)
		require.True(t, bytes.Equal(rootBefore, rootAfter), what)
		require.Nil(t, w.candidate.exclusiveOperation(), what)
	}
	relayedWorld := func(t *testing.T) *closingLeaseWorld {
		closingLeaseRelayedOriginal = true
		defer func() { closingLeaseRelayedOriginal = false }()
		w := newClosingLeaseWorld(t, "issue@01")
		require.NotEmpty(t, w.tx.RelayerAddr, "a relayed original")
		require.NotEmpty(t, w.tx.RelayerSignature)
		require.True(t, common.IsValidRelayedTxV3(w.tx))
		return w
	}

	t.Run("control: on the incomplete node a direct original is the node's fault", func(t *testing.T) {
		w := newClosingLeaseWorld(t, "issue@01")
		require.Empty(t, w.tx.RelayerAddr)
		incomplete(w)
		entered, code, err := enter(w)
		require.False(t, entered)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, nativeValidation.ErrLeaseOriginalSourceIncomplete)
	})
	t.Run("control: on a complete node a relayed original is refused", func(t *testing.T) {
		refused(t, relayedWorld(t), "valid relayed v3, complete source")
	})
	t.Run("on the incomplete node a valid relayed original is still the denial", func(t *testing.T) {
		w := relayedWorld(t)
		incomplete(w)
		refused(t, w, "valid relayed v3, incomplete source")
	})
	t.Run("on the incomplete node a relayer address alone is the denial", func(t *testing.T) {
		w := relayedWorld(t)
		w.tx.RelayerSignature = nil
		incomplete(w)
		refused(t, w, "relayer address without its signature, incomplete source")
	})
	t.Run("on the incomplete node a relayer signature alone is the denial", func(t *testing.T) {
		w := relayedWorld(t)
		w.tx.RelayerAddr = nil
		incomplete(w)
		refused(t, w, "relayer signature without its address, incomplete source")
	})
}
