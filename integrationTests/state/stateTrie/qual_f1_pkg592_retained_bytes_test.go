package stateTrie

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/stretchr/testify/require"
)

// The retained local fixture must preserve the exact encoded root nodes,
// not just the decoded account values, across reopening the same store.
func TestQualF1Pkg592RetainedRootBytes(t *testing.T) {
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	disk := sp220NewDisk(t)
	store, expected, err := sp220History(t, disk, checkpoints, true)
	require.NoError(t, err)
	require.NotEmpty(t, expected.root)
	require.NotEmpty(t, expected.childRoot)
	require.NotEqual(t, expected.root, expected.childRoot)
	roots := [][]byte{bytes.Clone(expected.root), bytes.Clone(expected.childRoot)}
	encoded := make([][]byte, len(roots))
	for i, root := range roots {
		raw, err := store.manager.Get(root)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		require.Equal(t, root, integrationTests.TestHasher.Compute(string(raw)))
		encoded[i] = bytes.Clone(raw)
	}
	store.close()

	reopened, _ := sp220Open(t, disk, checkpoints, 8, true)
	defer reopened.close()
	require.NoError(t, reopened.check(expected))
	for i, root := range roots {
		raw, err := reopened.manager.Get(root)
		require.NoError(t, err)
		require.Equal(t, encoded[i], raw)
		require.Equal(t, root, integrationTests.TestHasher.Compute(string(raw)))
	}
	actual, err := reopened.adb.RootHash()
	require.NoError(t, err)
	require.Equal(t, expected.root, actual)
	require.Zero(t, reopened.adb.JournalLen())
}
