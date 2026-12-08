package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A native class and writer are genuinely constructible before finality is
// installed. An unavailable collaborator still returns a refusal, never
// an association or output. No original or protected authority is simulated.
func TestR41R3UnboundHolderTerminal(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: holderSyntheticRecordBytes,
		Dependencies: gate, Setup: &SetupShard{},
	})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.NoError(t, writer.BindNativeRecordOwners(nil, nil, nil))
	require.Nil(t, a.inputs().finality)
	root, journal := qualSP224State(t, store)

	class, ok := writer.decision.owner().(*holderNativeClassOwner)
	require.True(t, ok)
	source, required, err := class.nativeHolderSuccessSource(a.inputs().finality)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Nil(t, source)
	require.False(t, required)

	boundary, err := newNativeRollbackContainment(store)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.completeHolderSuccess(writer)
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, boundary.outputs)
	afterRoot, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}
