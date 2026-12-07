package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Reuse the existing positive processor fixtures. They supply synthetic
// pre-token authority/admission inputs; nothing here constructs a new proof
// or claims canonical network finality. Check the committed native writes
// before and after trie recreation, including permanent intent identity,
// terminal status, recorded tombstone and retained-budget accounting.
func TestQualF5SP238WithdrawalAndIntentCancellationPersistence(t *testing.T) {
	t.Run("withdrawal preserves the open intent and exact tombstone", func(t *testing.T) {
		w := sp238WithdrawalNew(t, 0, nil, nil)
		w.arm(4000000)
		original := w.stored()
		require.NotEmpty(t, original)
		require.Empty(t, w.withdrawn())
		require.Equal(t, "OPEN", w.status())
		beforeCount, _ := w.budget()

		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		count, size := w.budget()
		require.Equal(t, beforeCount, count)
		require.Empty(t, w.w.results())
		store := w.w.store
		root, err := store.Commit()
		require.NoError(t, err)
		check := func() {
			t.Helper()
			actual, journal := qualSP224State(t, store)
			require.Equal(t, root, actual)
			require.Zero(t, journal)
			require.Equal(t, original, w.stored())
			require.Equal(t, "OPEN", w.status())
			require.Equal(t, w.decision, w.withdrawn())
			require.Zero(t, w.count())
			actualCount, actualSize := w.budget()
			require.Equal(t, count, actualCount)
			require.Equal(t, size, actualSize)
			actual, journal = qualSP224State(t, store)
			require.Equal(t, root, actual)
			require.Zero(t, journal)
		}
		check()
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		check()
	})

	t.Run("unused intent cancellation preserves the exact terminal record", func(t *testing.T) {
		w := sp238CancellationNew(t, 0, nil, nil)
		w.armCancellation(3000000)
		require.Equal(t, "OPEN", w.status())
		beforeCount, beforeSize := w.budget()
		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		count, size := w.budget()
		require.Equal(t, beforeCount, count)
		require.Equal(t, beforeSize+uint64(len("CANCELLED")-len("OPEN")), size)
		require.Empty(t, w.w.results())
		store := w.w.store
		root, err := store.Commit()
		require.NoError(t, err)
		expected := qualRecordFrame(w.ctx.intentBody, []byte("CANCELLED"), nil)
		check := func() {
			t.Helper()
			actual, journal := qualSP224State(t, store)
			require.Equal(t, root, actual)
			require.Zero(t, journal)
			require.Equal(t, expected, w.stored())
			require.Equal(t, "CANCELLED", w.status())
			require.Zero(t, w.count())
			actualCount, actualSize := w.budget()
			require.Equal(t, count, actualCount)
			require.Equal(t, size, actualSize)
			actual, journal = qualSP224State(t, store)
			require.Equal(t, root, actual)
			require.Zero(t, journal)
		}
		check()
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		check()
	})
}
