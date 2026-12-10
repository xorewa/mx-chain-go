package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// G19.H / AR-26: read-only proof at the existing protected observation seams.
// An unavailable native settings record is not an absent or correctly typed
// record. The test never calls the raw native writer on a failed read.
func TestQualPre10SP234NativeTypeObservationsRefuseUnavailableState(t *testing.T) {
	w := sp233New(t, true)
	w.typeRequired(true)
	shard := w.shards[1]
	typeLegs, _ := w.open(core.SemiFungibleESDT)
	envelope := w.envelope(typeLegs[1])
	args := shard.function.args
	faults := &sp222FaultStore{qualNativeStore: shard.store}
	args.Accounts = faults
	context := &verifiedAdminEffectContext{
		function: &AdminEffectFunction{args: args, codec: shard.function.codec},
		carrier:  w.carrier(),
	}
	assertUnchanged := func(root []byte, journal int) {
		t.Helper()
		require.Equal(t, root, shard.root())
		require.Equal(t, journal, shard.store.JournalLen())
	}
	for _, kind := range []string{"load", "read"} {
		t.Run("predecessor "+kind, func(t *testing.T) {
			root, journal := bytes.Clone(shard.root()), shard.store.JournalLen()
			faults.kind, faults.at, faults.count = "", 0, 0
			valid, err := context.StateHash(envelope)
			require.NoError(t, err)
			require.Equal(t, envelope.predecessor, valid)
			assertUnchanged(root, journal)

			faults.kind, faults.at, faults.count = kind, 1, 0
			value, err := context.StateHash(envelope)
			require.ErrorIs(t, err, errSP222Fault)
			require.Nil(t, value)
			require.Equal(t, 1, faults.count)
			assertUnchanged(root, journal)

			faults.kind = ""
			value, err = context.StateHash(envelope)
			require.NoError(t, err)
			require.Equal(t, valid, value)
			assertUnchanged(root, journal)
		})
	}

	// Install the exact native type with the existing accepted component leg.
	_, err := shard.deliver(typeLegs[1])
	require.NoError(t, err)
	require.Equal(t, []byte{0, burnReadinessTypeByte[core.SemiFungibleESDT]}, w.item(1))
	role := w.envelope(w.roleLeg(core.SemiFungibleESDT, "type observation"))
	for _, kind := range []string{"load", "read"} {
		t.Run("dependent "+kind, func(t *testing.T) {
			root, journal := bytes.Clone(shard.root()), shard.store.JournalLen()
			require.NoError(t, context.typeMaterialized(role))
			assertUnchanged(root, journal)

			faults.kind, faults.at, faults.count = kind, 1, 0
			require.ErrorIs(t, context.typeMaterialized(role), errSP222Fault)
			require.Equal(t, 1, faults.count)
			assertUnchanged(root, journal)

			faults.kind = ""
			require.NoError(t, context.typeMaterialized(role))
			assertUnchanged(root, journal)
		})
	}
	t.Run("non-user account observation", func(t *testing.T) {
		root, journal := bytes.Clone(shard.root()), shard.store.JournalLen()
		require.NoError(t, context.typeMaterialized(role))
		assertUnchanged(root, journal)
		context.function.args.Accounts = &sp222ForeignStore{qualNativeStore: shard.store}
		require.ErrorIs(t, context.typeMaterialized(role), ErrTokenTypeNotMaterialized)
		assertUnchanged(root, journal)
		context.function.args.Accounts = faults
		require.NoError(t, context.typeMaterialized(role))
		assertUnchanged(root, journal)
	})
}
