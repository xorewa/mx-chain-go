package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Fault only the recovery head read inside verifyInactiveRecoveryAt. The
// requalification head and lifecycle reads must remain available.
type y13RecoveryReadFault struct {
	state.AccountsAdapter
	key   []byte
	cause error
	reads int
}

func (s *y13RecoveryReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &y13RecoveryReadFaultAccount{UserAccountHandler: a.(state.UserAccountHandler), store: s}, nil
}

type y13RecoveryReadFaultAccount struct {
	state.UserAccountHandler
	store *y13RecoveryReadFault
}

func (a *y13RecoveryReadFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.store.key) {
		a.store.reads++
		if a.store.reads == 1 {
			return nil, 0, a.store.cause
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestQualY13NativeCEBRecoveryReadFaultKeepsClassAndCause(t *testing.T) {
	f := qualRequalNew(t, 0, "OPEN")
	f.start()
	x39SyntheticIdleRecovery(f)
	f.leg("CLOSED", ConvergenceFamilyCEB, "CLOSURE_ACK")
	tr, _ := f.phase(ConvergenceFamilyCEB, "DRWAQuiescenceAck", false)
	_, raw, err := f.owner.phases.encode(*tr)
	require.NoError(t, err)
	b := mustX39NativeBinding(t, f.owner.gate.codec, raw)
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, f.owner.gate, 3)
	require.NoError(t, err)
	require.NoError(t, owner.VerifyTransition(*b))
	key, err := recoveryRecordKey(f.owner.gate.codec, b.Token)
	require.NoError(t, err)
	base := f.node.store.AccountsAdapter
	defer func() { f.node.store.AccountsAdapter = base }()
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"node local", func(e error) error {
			return vm.DRWALocalRecordFault("Y13 recovery read", ErrNativeConvergenceFamilyUnavailable, e)
		}, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("TEST ONLY Y13 recovery head read fault")
			fault := &y13RecoveryReadFault{AccountsAdapter: base, key: key, cause: tc.wrap(cause)}
			f.node.store.AccountsAdapter = fault
			err := owner.VerifyTransition(*b)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, vm.DRWAOriginalError(err), cause)
			require.Equal(t, 1, fault.reads, "the selected read is verifyInactiveRecoveryAt's recovery head")
			f.node.store.AccountsAdapter = base
		})
	}
	wrong := *b
	wrong.Action = bytes.Repeat([]byte{0x55}, len(b.Action))
	requireR57Deterministic(t, owner.VerifyTransition(wrong), ErrNativeConvergenceFamilyUnavailable)
}
