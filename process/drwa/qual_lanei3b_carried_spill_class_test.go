package drwa

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (sub-lane B): the INITIAL carried spill is this node's own
// temporary work store. Its faults are node-local at source; a duplicate
// result identity and the presence or content of a carried result follow the
// authenticated selected headers alone (deterministic). The store keeps no
// progress cursor: no outcome is pending.

func qualLaneI3BNodeLocal(t *testing.T, err error, name string) {
	t.Helper()
	require.Error(t, err, name)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
	require.ErrorIs(t, err, ErrFinalityImport, "%s: the refusal sentinel is kept for errors.Is", name)
}

func qualLaneI3BPublic(t *testing.T, err error, name string) {
	t.Helper()
	require.ErrorIs(t, err, ErrFinalityImport, name)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, name)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), name)
}

func TestQualLaneI3BCarriedSpillStoreClassesAtSource(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	_, err := NewInitialCarriedStore()
	qualLaneI3BNodeLocal(t, err, "this node cannot create its work store")
	t.Setenv("TMPDIR", t.TempDir())

	var absent *InitialCarriedStore
	qualLaneI3BNodeLocal(t, absent.Put([]byte("k"), []byte("v")), "absent store: put")
	_, _, err = absent.Get([]byte("k"))
	qualLaneI3BNodeLocal(t, err, "absent store: get")
	qualLaneI3BNodeLocal(t, absent.Delete([]byte("k")), "absent store: delete")
	_, err = absent.Empty()
	qualLaneI3BNodeLocal(t, err, "absent store: iterate")
	qualLaneI3BNodeLocal(t, absent.Close(), "absent store: close")

	store, err := NewInitialCarriedStore()
	require.NoError(t, err)
	path := store.path
	t.Cleanup(func() { _ = store.Close() })

	// Deterministic: a second carrier of the same native result identity.
	require.NoError(t, store.Put([]byte("k"), []byte("v")))
	qualLaneI3BPublic(t, store.Put([]byte("k"), []byte("other")), "duplicate identity")
	got, present, err := store.Get([]byte("k"))
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, []byte("v"), got, "the refusal keeps the first result")
	// An identity never carried is not present, and not an error.
	_, present, err = store.Get([]byte("never carried"))
	require.NoError(t, err)
	require.False(t, present)

	// Node-local: a stored record Put never writes.
	require.NoError(t, store.db.Put([]byte("empty"), nil, nil))
	_, _, err = store.Get([]byte("empty"))
	qualLaneI3BNodeLocal(t, err, "empty stored record")
	require.NoError(t, store.db.Delete([]byte("empty"), nil))

	// Node-local: a write fault while the record reads still succeed.
	require.NoError(t, store.db.SetReadOnly())
	qualLaneI3BNodeLocal(t, store.Put([]byte("k2"), []byte("v")), "write fault")
	qualLaneI3BNodeLocal(t, store.Delete([]byte("k")), "delete fault")
	_, present, err = store.Get([]byte("k"))
	require.NoError(t, err)
	require.True(t, present, "the read side is unchanged")

	// Node-local: a closed database under the store.
	require.NoError(t, store.db.Close())
	_, _, err = store.Get([]byte("k"))
	qualLaneI3BNodeLocal(t, err, "read fault")
	qualLaneI3BNodeLocal(t, store.Put([]byte("k3"), []byte("v")), "has fault")
	_, err = store.Empty()
	qualLaneI3BNodeLocal(t, err, "iterate fault")
	qualLaneI3BNodeLocal(t, store.Close(), "close fault")
	require.NoDirExists(t, path)
}

func TestQualLaneI3BInitialShardMetaRootSpillClasses(t *testing.T) {
	x := newQualR31C1ShardWith(t, nil)
	size := x.args.Hasher.Size()
	open := func(t *testing.T) *InitialCarriedStore {
		t.Helper()
		store, err := NewInitialCarriedStore()
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	result := qualR31C1Result(x.originHeader, x.origin, x.originRoot)
	raw, err := x.args.Marshaller.Marshal(result)
	require.NoError(t, err)

	t.Run("deterministic", func(t *testing.T) {
		store := open(t)
		_, err := initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
		qualLaneI3BPublic(t, err, "no later selected header carried the V3 result")
		require.NoError(t, store.Put(x.legacy, raw))
		_, err = initialShardMetaRootSpill(x.legacyHeader, x.legacy, store, x.args.Marshaller, size)
		qualLaneI3BPublic(t, err, "a carried result cannot replace a legacy root")
		require.NoError(t, store.Delete(x.legacy))
		wrong, err := x.args.Marshaller.Marshal(qualR31C1Result(x.originHeader, x.origin, x.originRoot[:1]))
		require.NoError(t, err)
		require.NoError(t, store.Put(x.origin, wrong))
		_, err = initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
		qualLaneI3BPublic(t, err, "the carried result does not bind the header")
		_, present, err := store.Get(x.origin)
		require.NoError(t, err)
		require.True(t, present, "a refusal does not consume the carried result")
	})
	t.Run("node-local", func(t *testing.T) {
		store := open(t)
		require.NoError(t, store.Put(x.origin, []byte("not a native result")))
		_, err := initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
		qualLaneI3BNodeLocal(t, err, "this node's own spilled bytes do not decode")

		store = open(t)
		require.NoError(t, store.Put(x.origin, raw))
		require.NoError(t, store.db.SetReadOnly())
		root, err := initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
		qualLaneI3BNodeLocal(t, err, "the resolved result cannot be removed from this node's spill")
		require.Nil(t, root)

		require.NoError(t, store.db.Close())
		_, err = initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
		qualLaneI3BNodeLocal(t, err, "this node's spill cannot be read")
	})
	t.Run("control", func(t *testing.T) {
		store := open(t)
		require.NoError(t, store.Put(x.origin, raw))
		root, err := initialShardMetaRootSpill(x.originHeader, x.origin, store, x.args.Marshaller, size)
		require.NoError(t, err)
		require.Equal(t, x.originRoot, root)
		empty, err := store.Empty()
		require.NoError(t, err)
		require.True(t, empty, "the resolved result is consumed")
	})
}
