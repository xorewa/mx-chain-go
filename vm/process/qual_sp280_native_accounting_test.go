package process

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type sp280AccountingLease struct {
	qualD20CallLease
	got     vm.DRWANativeAccounting
	err     error
	enabled bool
}

func (l *sp280AccountingLease) DRWANativeAccountingEnabled() bool { return l.enabled }
func (l *sp280AccountingLease) RecordDRWANativeAccounting(a vm.DRWANativeAccounting) error {
	l.got = a
	return l.err
}

func TestQualSP280NativeAccountingHandoff(t *testing.T) {
	s := &systemVM{}
	lease := &sp280AccountingLease{enabled: true}
	call := &drwaNativeCall{vm: s, lease: lease, active: true, validated: true}
	a := vm.DRWANativeAccounting{ChargedGas: 117}
	require.True(t, s.DRWANativeAccountingEnabled(call))
	require.NoError(t, s.RecordDRWANativeAccounting(call, a))
	require.Equal(t, a, lease.got)
	require.False(t, s.DRWANativeAccountingEnabled(&qualD20ForgedHandoff{}))
	require.ErrorIs(t, s.RecordDRWANativeAccounting(&qualD20ForgedHandoff{}, a), vm.ErrDRWAExecution)
	call.mut.Lock()
	require.False(t, s.DRWANativeAccountingEnabled(call))
	require.ErrorIs(t, s.RecordDRWANativeAccounting(call, a), vm.ErrDRWAExecution)
	call.mut.Unlock()
	require.True(t, call.misused.Load())
	require.ErrorIs(t, s.RecordDRWANativeAccounting(call, a), vm.ErrDRWAExecution)
	call.misused.Store(false)
	call.lease = &qualD20CallLease{}
	require.False(t, s.DRWANativeAccountingEnabled(call))
	require.ErrorIs(t, s.RecordDRWANativeAccounting(call, a), vm.ErrDRWAExecution)
	call.lease = lease
	lease.err = errors.New("retention fault")
	require.ErrorIs(t, s.RecordDRWANativeAccounting(call, a), lease.err)
	require.False(t, s.DRWANativeAccountingEnabled(call))
	require.ErrorIs(t, call.failure, vm.ErrDRWAExecution)
}
