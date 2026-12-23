package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY20SelectedRootBindingCodecFaultKeepsClassAndCause(t *testing.T) {
	f := qualRequalNew(t, 0, "OPEN")
	f.start()
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRoot, f.owner.gate, 3)
	require.NoError(t, err)
	transition, _ := f.phase(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", true)
	_, binding, err := f.owner.phases.encode(*transition)
	require.NoError(t, err)
	selected := &x54TestOnlyRootSource{}
	selected.selected.PhaseBindings[0] = binding
	owner.root = &RootNativeWriter{source: selected}
	cause := errors.New("synthetic local binding codec fault")
	codec := f.owner.gate.codec
	prior := codec.marshaller
	codec.marshaller = &testscommon.MarshallerStub{UnmarshalCalled: func(interface{}, []byte) error {
		return vm.DRWALocalRecordFault("native phase binding codec", cause)
	}}
	t.Cleanup(func() { codec.marshaller = prior })
	_, err = owner.rootTransition(f.proposal.token, "ROOT_FENCE_ACK")
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
