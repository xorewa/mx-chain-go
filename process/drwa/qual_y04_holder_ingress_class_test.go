package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The reserved builtin is the first consumer of evaluated-header failures.
// Only a deterministic pre-enforcement block gets the public not-enabled
// answer; a local or pending source fault must fail block execution.
func TestY04HolderReservedIngressKeepsHeaderFaultClass(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"deterministic", func(e error) error { return e }, vm.DRWADeterministic},
		{"node-local", func(e error) error { return vm.DRWALocalRecordFault("test evaluated header", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test evaluated-header fault")
			f := &holderDecisionOriginalFunction{setup: &SetupShard{source: sp238HIssued{err: tc.wrap(cause)}}}
			out, err := f.ProcessBuiltinFunction(nil, nil, nil)
			require.Nil(t, out)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.Equal(t, tc.class != vm.DRWADeterministic, vm.IsDRWAHookFailure(err))
		})
	}
	pre := errors.New("test before enforcement")
	f := &holderDecisionOriginalFunction{setup: &SetupShard{source: sp238HIssued{err: errors.Join(ErrHeaderTimeBeforeEnforcement, pre)}}}
	_, err := f.ProcessBuiltinFunction(nil, nil, nil)
	require.ErrorIs(t, err, ErrHeaderTimeBeforeEnforcement)
	require.ErrorIs(t, err, pre)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.False(t, vm.IsDRWAHookFailure(err))
}
