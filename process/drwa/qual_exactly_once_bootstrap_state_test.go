package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// Exactly-once application of the bootstrap-state carrier on an execution
// shard (BootstrapState.Apply, the DRWABootstrapState built-in's owner). Its
// records are keyed on the hash of the phase binding the carrier names; the
// binding is checked against every other carried value (token, intent,
// target preimage, authority material, profiles), and the shard's commitment
// to its own local state is its value. A repeat is accepted only when it is
// the same binding over the same local state, and writes nothing.

// eoApply runs one application as the shard's result processor does: with
// everything the call wrote reverted when it fails.
func eoApply(t *testing.T, b *sp238Bootstrap, s *BootstrapState, call bootstrapStateCall) (bool, error) {
	t.Helper()
	snapshot := b.store.JournalLen()
	applied, err := s.Apply(call)
	if err != nil {
		require.NoError(t, b.store.RevertToSnapshot(snapshot))
	}
	return applied, err
}

func eoBootstrapNew(t *testing.T) *sp238Bootstrap {
	t.Helper()
	b := sp238BootstrapNew(t)
	_, err := b.store.Commit()
	require.NoError(t, err)
	return b
}

func TestQualExactlyOnceBootstrapStateDuplicateWritesNothing(t *testing.T) {
	b := eoBootstrapNew(t)
	s := b.owner()
	applied, err := eoApply(t, b, s, b.call)
	require.NoError(t, err)
	require.True(t, applied)
	_, err = b.store.Commit()
	require.NoError(t, err)
	state := b.value(b.stateKey())
	eoUnchanged(t, b.store, "the same call again", func() error {
		applied, err = eoApply(t, b, s, b.call)
		return err
	})
	require.False(t, applied)
	require.Equal(t, state, b.value(b.stateKey()))
}

func TestQualExactlyOnceBootstrapStateUnboundFieldsNeverApplyAgain(t *testing.T) {
	b := eoBootstrapNew(t)
	s := b.owner()
	_, err := eoApply(t, b, s, b.call)
	require.NoError(t, err)
	_, err = b.store.Commit()
	require.NoError(t, err)
	state, ack := b.value(b.stateKey()), b.value(b.ackKey())
	with := func(change func(*bootstrapStateCall)) bootstrapStateCall {
		call := b.call
		call.materials = append([][]byte(nil), b.call.materials...)
		change(&call)
		return call
	}
	for label, call := range map[string]bootstrapStateCall{
		"binding re-encoded":      with(func(c *bootstrapStateCall) { c.binding = eoReencoded(c.binding) }),
		"another manager":         with(func(c *bootstrapStateCall) { c.manager = make([]byte, len(c.manager)) }),
		"another intent":          with(func(c *bootstrapStateCall) { c.intentID = qualA38Hash([]byte("another intent")) }),
		"another token":           with(func(c *bootstrapStateCall) { c.token = []byte("OTHER-abcdef") }),
		"another public schema":   with(func(c *bootstrapStateCall) { c.publicSchemaProfile = []byte("another schema") }),
		"another network profile": with(func(c *bootstrapStateCall) { c.networkProfile = []byte("another network") }),
		"other carried effects":   with(func(c *bootstrapStateCall) { c.effects = [2][]byte{c.effects[1], c.effects[0]} }),
	} {
		eoRefused(t, b.store, label, func() error {
			applied, e := eoApply(t, b, s, call)
			require.False(t, applied, label)
			return e
		})
	}
	// The authority material in another order is the same set: the dependency
	// commitment is order-free, so this is the same application, a duplicate.
	swapped := with(func(c *bootstrapStateCall) { c.materials[0], c.materials[1] = c.materials[1], c.materials[0] })
	eoUnchanged(t, b.store, "authority material in another order", func() error {
		applied, e := eoApply(t, b, s, swapped)
		require.False(t, applied)
		return e
	})
	require.Equal(t, state, b.value(b.stateKey()))
	require.Equal(t, ack, b.value(b.ackKey()))
}

func TestQualExactlyOnceBootstrapStateAfterRestart(t *testing.T) {
	b := eoBootstrapNew(t)
	_, err := eoApply(t, b, b.owner(), b.call)
	require.NoError(t, err)
	root, err := b.store.Commit()
	require.NoError(t, err)
	require.NoError(t, b.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	b.gate = sp238Gate(t, b.store)
	var applied bool
	eoUnchanged(t, b.store, "the same call after restart", func() error {
		applied, err = eoApply(t, b, b.owner(), b.call)
		return err
	})
	require.False(t, applied)
}

func TestQualExactlyOnceBootstrapStateAfterRollback(t *testing.T) {
	b := eoBootstrapNew(t)
	s := b.owner()
	root, snapshot := eoState(t, b.store)
	_, err := eoApply(t, b, s, b.call)
	require.NoError(t, err)
	require.NoError(t, b.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, b.store)
	require.Equal(t, root, after)
	require.Empty(t, b.value(b.stateKey()))
	require.Empty(t, b.value(b.ackKey()))
	applied, err := eoApply(t, b, s, b.call)
	require.NoError(t, err)
	require.True(t, applied, "exactly one later application")
	eoUnchanged(t, b.store, "again after the later application", func() error {
		applied, err = eoApply(t, b, s, b.call)
		return err
	})
	require.False(t, applied)
}

func TestQualExactlyOnceBootstrapStateTwiceInOneBlock(t *testing.T) {
	b := eoBootstrapNew(t)
	s := b.owner()
	first, err := eoApply(t, b, s, b.call)
	require.NoError(t, err)
	var second bool
	eoUnchanged(t, b.store, "the second in the same block", func() error {
		second, err = eoApply(t, b, s, b.call)
		return err
	})
	require.True(t, first)
	require.False(t, second)
	_, err = b.store.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, b.value(b.stateKey()))
}
