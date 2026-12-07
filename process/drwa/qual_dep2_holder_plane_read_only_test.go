package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Labelled test supplier for the future P12 producer (receiving row SP2-58).
// This specimen validates delivery of the detached read-only binding in the
// isolated fixture. It is never installed on an admission or writer.
type dep2PlaneReadbackSupplier struct {
	t      *testing.T
	header *HeaderTimeContext
	want   HolderAppliedPlaneBinding
	calls  int
}

func (s *dep2PlaneReadbackSupplier) IsInterfaceNil() bool { return s == nil }
func (*dep2PlaneReadbackSupplier) VerifyHolderDecisionPlane([]byte, uint64) error {
	return ErrHolderDecisionAdmission
}

func (s *dep2PlaneReadbackSupplier) VerifyNativeHolderAppliedPlane(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	s.calls++
	require.Same(s.t, s.header, header)
	require.Equal(s.t, s.want, binding)
	return nil
}

func TestDep2HolderPlaneReadOnlyConsumer(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, false,
		func(a *HolderDecisionAdmission, header *HeaderTimeContext, current *currentLocalView, want HolderAppliedPlaneBinding) {
			store := a.args.Accounts
			root, journal := qualSP224State(t, store)
			supplier := &dep2PlaneReadbackSupplier{t: t, header: header, want: want.clone()}
			inputs := a.inputs()
			require.Nil(t, inputs.plane)
			inputs.plane = supplier // local call input only; no installed owner
			got, err := a.verifyNativeHolderPlane(inputs, header, want.Token, want.CEBEpoch, want.CEBHash, want.DependencyHash, current)
			require.NoError(t, err)
			require.Equal(t, want, got)
			require.Equal(t, 1, supplier.calls)
			require.Nil(t, a.inputs().plane)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}
