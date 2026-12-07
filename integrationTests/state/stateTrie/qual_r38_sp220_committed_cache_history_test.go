package stateTrie

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Committed ordinary data are read from three distinct healthy account
// roots, including repeated historical reads and fresh process-local caches.
func TestQualR38SP220CommittedCacheHistory(t *testing.T) {
	disk := sp220NewDisk(t)
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	store, _ := sp220Open(t, disk, checkpoints, 1, false)
	t.Cleanup(func() {
		if store != nil {
			store.close()
		}
	})
	addresses := [][]byte{bytes.Repeat([]byte{0x55}, 32), bytes.Repeat([]byte{0x66}, 32)}
	keys := [][]byte{[]byte("stock/count"), []byte("stock/label")}
	model := [3][2][2][]byte{
		{{[]byte("one"), {0, 1, 255}}, {[]byte("two"), {0, 2, 254}}},
		{{[]byte("three"), {0, 1, 255}}, {[]byte("two"), {0, 2, 254}}},
		{{[]byte("three"), {0, 1, 255}}, {[]byte("four"), {0, 3, 253}}},
	}
	var roots [3][]byte
	var children [3][2][]byte
	check := func(g int) {
		t.Helper()
		root, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, roots[g], root)
		require.Zero(t, store.adb.JournalLen())
		for i, address := range addresses {
			account, err := store.adb.GetExistingAccount(address)
			require.NoError(t, err)
			require.Equal(t, children[g][i], account.(state.UserAccountHandler).GetRootHash())
			for j, key := range keys {
				value, err := store.read(address, key)
				require.NoError(t, err)
				require.Equal(t, model[g][i][j], value)
			}
		}
	}
	for g := range model {
		for i, address := range addresses {
			for j, key := range keys {
				if g == 0 || !bytes.Equal(model[g-1][i][j], model[g][i][j]) {
					store.write(address, key, model[g][i][j])
				}
			}
		}
		root, err := store.adb.Commit()
		require.NoError(t, err)
		roots[g] = bytes.Clone(root)
		for i, address := range addresses {
			account, err := store.adb.GetExistingAccount(address)
			require.NoError(t, err)
			children[g][i] = bytes.Clone(account.(state.UserAccountHandler).GetRootHash())
		}
		check(g)
	}
	require.NotEqual(t, roots[0], roots[1])
	require.NotEqual(t, roots[1], roots[2])
	require.NotEqual(t, children[0][0], children[1][0])
	require.Equal(t, children[0][1], children[1][1])
	require.Equal(t, children[1][0], children[2][0])
	require.NotEqual(t, children[1][1], children[2][1])
	recreate := func(g int) {
		t.Helper()
		require.NoError(t, store.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[g])))
		check(g)
		check(g)
	}
	for _, g := range []int{0, 2, 1, 0, 2} {
		recreate(g)
	}
	store.close()
	store = nil
	store, _ = sp220Open(t, disk, checkpoints, 1, false)
	for _, g := range []int{1, 0, 2, 1, 2} {
		recreate(g)
	}
}
