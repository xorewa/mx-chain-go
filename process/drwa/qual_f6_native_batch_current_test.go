package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The actual shard current reader observes SETUP after registration and
// readiness. Readiness is not permission to forward value, nor does this
// control certify a current holder or a source carrier.
func TestQualF6NativeBatchCurrentRejectsReadySetup(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	token := bytes.Clone(ceb.body.token)
	binding := sp238SReady(t, ceb)
	output, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", binding))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	root, journal := n.root(), n.store.JournalLen()

	boundary := &RollbackContainment{stores: []state.AccountsAdapter{n.store}, nativeOwned: true}
	reader, err := setup.currentLifecycleInBoundary(boundary)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		err := op.withWrite(boundary, n.store, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				epoch, hash, readErr := currentNativeValueBinding(reader, token)
				require.NoError(t, readErr)
				require.Equal(t, uint64(1), epoch)
				require.Equal(t, ceb.hash, hash)
				// Returned bindings are observations only. The actual current
				// reader neither invents a binding for ordinary tokens nor
				// exposes its retained bytes to the consumer.
				hash[0] ^= 1
				epoch, hash, readErr = currentNativeValueBinding(reader, token)
				require.NoError(t, readErr)
				require.Equal(t, uint64(1), epoch)
				require.Equal(t, ceb.hash, hash)
				ordinaryEpoch, ordinaryHash, absent := currentNativeValueBinding(reader, []byte("ORDINARY-abcdef"))
				require.ErrorIs(t, absent, errCurrentLocalDependency)
				require.Zero(t, ordinaryEpoch)
				require.Nil(t, ordinaryHash)
				ordinaryEpoch, ordinaryHash, absent = currentNativeValueBinding(nil, token)
				require.ErrorIs(t, absent, errCurrentLifecycle)
				require.Zero(t, ordinaryEpoch)
				require.Nil(t, ordinaryHash)
				return withNativeValueOpen(reader, n.context, token, epoch, hash)
			}, errOrderedBatch)
		})
		return nil, err
	})
	require.ErrorIs(t, err, errLifecycleClosed)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
	require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP"), n.value(sp238SLifecycleKey(sp238SToken)))
}
