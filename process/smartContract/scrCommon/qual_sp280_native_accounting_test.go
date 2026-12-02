package scrCommon

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type sp280AccountingPhysical struct {
	qualSP281CLaneFPhysical
	got vm.DRWANativeAccounting
	err error
}

func (p *sp280AccountingPhysical) DRWANativeAccountingEnabled(h vm.DRWANativeCallHandoff) bool {
	return h == p.handoff
}
func (p *sp280AccountingPhysical) RecordDRWANativeAccounting(h vm.DRWANativeCallHandoff, a vm.DRWANativeAccounting) error {
	if h != p.handoff {
		return vm.ErrDRWAExecution
	}
	p.got = a
	return p.err
}

func TestQualSP280NativeAccountingPhysical(t *testing.T) {
	var c *DRWANativeCall
	a := vm.DRWANativeAccounting{ChargedGas: 117}
	require.False(t, c.AccountingEnabled())
	require.ErrorIs(t, c.RecordAccounting(a), vm.ErrDRWAExecution)
	p := &sp280AccountingPhysical{}
	p.handoff = &qualD20CommonToken{}
	c = &DRWANativeCall{physical: p, handoff: p.handoff}
	require.False(t, c.AccountingEnabled())
	require.ErrorIs(t, c.RecordAccounting(a), vm.ErrDRWAExecution)
	c.executed.Store(true)
	require.True(t, c.AccountingEnabled())
	require.NoError(t, c.RecordAccounting(a))
	require.Equal(t, a, p.got)
	c.physical = &qualD20CommonRefusalPhysical{}
	require.False(t, c.AccountingEnabled())
	require.ErrorIs(t, c.RecordAccounting(a), vm.ErrDRWAExecution)
	c.physical = p
	p.err = errors.New("retention fault")
	require.ErrorIs(t, c.RecordAccounting(a), p.err)
	require.False(t, c.AccountingEnabled())
	require.ErrorIs(t, c.RecordAccounting(a), vm.ErrDRWAExecution)
}
