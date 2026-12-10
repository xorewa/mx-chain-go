package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Remove persisted data from an actual native delivery to simulate storage
// loss. Reconstruction must not turn an unresolved regulated token ordinary.
func TestQualR17SP222RegistryRestoredProjectionRequiresCompletePendingData(t *testing.T) {
	const token = "TOKEN-abcdef"
	w, b, input := r17RegistryCoverageWorld(t)
	w.beginRegistry(b)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(b)
	w.restart()
	w.status(token, true, false)
	root := w.root()
	codec, err := newRegistrationRecords(w.faults, w.mar, w.imp.args.Hasher, w.imp.args.MaxRecordBytes)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: codec}
	pendingKey, err := records.key("pending", registryFinalKey([]byte(token)))
	require.NoError(t, err)
	for _, key := range [][]byte{registryPendingOrdinalKey(0), pendingKey} {
		account, err := w.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		u := account.(state.UserAccountHandler)
		require.NoError(t, u.SaveKeyValue(key, nil))
		require.NoError(t, w.store.SaveAccount(u))
		require.ErrorIs(t, w.registry.reconstruct(w.root()), ErrInvalidRegistryDelta)
		_, err = w.registry.ClassifyToken([]byte(token))
		require.ErrorIs(t, err, ErrClassificationUnresolved)
		require.NoError(t, w.store.RevertToSnapshot(0))
		require.Equal(t, root, w.root())
		require.NoError(t, w.registry.BeginExecution())
		w.status(token, true, false)
	}
}
