package stateTrie

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A complete retained history is consumed through the real sync and disk
// readback interfaces. The pre-existing positive history owns its expected
// records; this test adds two independently persisted target stores without
// modifying or disabling any storage validation or recovery guard.
func TestQualR38SP220CompleteHistorySyncAndColdReadback(t *testing.T) {
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	sourceDisk := sp220NewDisk(t)
	source, model, err := sp220History(t, sourceDisk, checkpoints, true)
	require.NoError(t, err)
	t.Cleanup(source.close)
	// Fixed positive history schedule, independently expected cardinalities.
	require.Len(t, model.leaves, 20)
	require.Equal(t, []byte("block-24"), model.ordinary["counter"])
	require.NotEmpty(t, model.root)
	require.NotEmpty(t, model.childRoot)

	check := func(store *sp220Store) {
		t.Helper()
		require.NoError(t, store.check(model))
		root, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, model.root, root)
		require.Zero(t, store.adb.JournalLen())
	}
	check(source)
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			disk := sp220NewDisk(t)
			target, _ := sp220Open(t, disk, checkpoints, 8, true)
			t.Cleanup(func() {
				if target != nil {
					target.close()
				}
			})
			marker := &sp220Marker{}
			require.NoError(t, sp220Syncer(t, target, source.manager, nil, 5*time.Second).SyncAccounts(model.root, marker))
			require.True(t, marker.marked)
			check(target)
			target.close()
			target = nil
			target, _ = sp220Open(t, disk, checkpoints, 8, true)
			check(target)
			// Healthy, already-complete recovery path must preserve the same
			// committed state and readiness after a disk verification.
			marker = &sp220Marker{}
			require.NoError(t, sp220Syncer(t, target, source.manager, nil, 5*time.Second).SyncAccountsWithDiskCheck(model.root, marker, 8))
			require.True(t, marker.marked)
			check(target)
			check(source)
		})
	}
}
