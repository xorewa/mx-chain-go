package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Owner decision 69: "No missing-record-means-zero convention." An effect
// whose token's accumulator is gone from the node's state (planted: the
// product never deletes an accumulator) cannot be closed: the acknowledgement
// that would close it is refused, nothing of it remains once the calling
// native call has reverted, and the effect stays open. With the accumulator in place the
// same acknowledgement closes it (control).
func TestQualSP238AnEffectCannotCloseWithoutItsTokensAccumulator(t *testing.T) {
	run := func(remove bool) {
		w := sp238DriversNew(t)
		token := []byte(sp232Token)
		open := sp238Open(t, w)
		require.NoError(t, w.effects.SetOpenEffects(open))
		w.acknowledgeMember(0, 1, 2)
		require.NoError(t, open.Initialize(token))
		output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<20)
		require.NoError(t, err)
		legs := sp232Transfers(output)
		ids, err := w.readiness.Effects(token)
		require.NoError(t, err)
		for shard := uint32(0); shard < 3; shard++ {
			w.apply(shard, legs[shard])
		}
		present := func(shard uint32) error {
			evidence := w.evidence(w.shards[shard], ids[0], shard)
			_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[0], sp238Index(shard), evidence), 1<<20)
			return e
		}
		require.NoError(t, present(0))
		require.NoError(t, present(1))
		if !remove {
			require.NoError(t, present(2))
			count, _, readErr := open.Read(token)
			require.NoError(t, readErr)
			require.EqualValues(t, 1, count)
			return
		}
		key, err := open.key(token)
		require.NoError(t, err)
		sp238Put(t, w.accounts, key, nil)
		_, _, err = open.Read(token)
		require.ErrorIs(t, err, ErrOpenEffects)
		// The owner writes the effect's closing before it reaches the
		// accumulator and relies on its caller's journal: the native call
		// that runs a driver reverts to its snapshot when the driver fails.
		// The snapshot is taken and reverted here as that caller does; after
		// it the state is exactly the state before the call.
		before := w.metaRoot()
		snapshot := w.accounts.JournalLen()
		e := present(2)
		require.ErrorIs(t, e, ErrInvalidAdminEffect)
		require.ErrorIs(t, e, ErrOpenEffects)
		require.NotEqual(t, before, w.metaRoot(), "the refused call had written before it failed")
		require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
		require.Equal(t, before, w.metaRoot(), "every write of it is in the caller's journal")
		require.Error(t, w.readiness.Verify(token), "the readiness is not complete")
	}
	run(false)
	run(true)
}
