package state_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SP2-20 / P20 (Part A L6372-6375: no protocol-owned record is created,
// overwritten or deleted). Native Recreate attaches the requested hash to the
// node it decodes from storage. A protected child whose stored root node was
// replaced by another valid node under the same digest must therefore be
// refused by every owner that opens it from storage, not only by the reader:
// a staging write that derives a successor from the substituted content would
// silently overwrite the protected leaves the record commits to.
func TestQualSP220StagingRefusesSubstitutedChildRootNode(t *testing.T) {
	leaf := sp220Leaf("nonce-000", "changed")
	update := func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{leaf}, nil }

	for _, name := range []string{"read", "derived stage", "exact stage"} {
		t.Run(name, func(t *testing.T) {
			f := sp220NewFixtureOn(t, 8, false)
			older := bytes.Clone(f.record)
			f.stage(8, "second")
			f.commit()
			current := bytes.Clone(f.record)
			require.NotEqual(t, older, current)

			storage := f.main.GetStorageManager()
			authentic, err := storage.Get(current)
			require.NoError(t, err)
			substitute, err := storage.Get(older)
			require.NoError(t, err)
			// A valid node of the same child history, stored under the current digest.
			require.NoError(t, storage.Put(current, substitute))

			journal := f.adb.JournalLen()
			switch name {
			case "read":
				_, err = f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, [][]byte{leaf.Key})
			case "derived stage":
				var successor []byte
				successor, err = f.derive([][]byte{leaf.Key}, update, sp220Identity)
				require.Nil(t, successor)
			default:
				err = f.adb.StageProtectedChildTrie(f.address, f.key, f.record, bytes.Repeat([]byte{9}, 32), []core.TrieData{leaf})
			}
			require.ErrorContains(t, err, "invalid protected child trie", "a substituted child root node must be refused")
			require.Equal(t, journal, f.adb.JournalLen(), "a refused open journals nothing")
			require.Equal(t, current, f.checkpointRecord(), "the protected record is unchanged")

			// With the authentic node restored, the same operations succeed and
			// read the current history, not the substituted one.
			require.NoError(t, storage.Put(current, authentic))
			leaves, err := f.adb.ReadProtectedChildLeaves(f.address, f.key, f.record, f.leaves)
			require.NoError(t, err)
			for i, read := range leaves {
				require.Equal(t, []byte(fmt.Sprintf("second/%d", i)), read.Value)
			}
			successor, err := f.derive([][]byte{leaf.Key}, update, sp220Identity)
			require.NoError(t, err)
			require.NotEqual(t, current, successor)
		})
	}
}
