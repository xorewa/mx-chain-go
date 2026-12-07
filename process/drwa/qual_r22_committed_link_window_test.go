package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// A committed observer uses the same bounded R1 geometry as execution, but
// reads its selected native account without opening another journal entry.
// This is component qualification, not live proof or registration admission.
func TestQualR22CommittedLinkWindowReadOnly(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	f, protected := qualProtectedFixture(t, false)
	w := &metaLinkWindow{state: protected, entries: entries, hashBytes: f.args.Hasher.Size()}
	first := f.args.Hasher.Compute("committed native predecessor")
	second := f.args.Hasher.Compute("next committed native predecessor")
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: 1, PrevHash: first}))
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: 2, PrevHash: second}))
	root, err := f.adb.Commit()
	require.NoError(t, err)

	account, err := protected.systemAccount()
	require.NoError(t, err)
	committed := &committedMetaLinkWindow{window: w, account: account}
	require.False(t, committed.IsInterfaceNil())
	require.Equal(t, entries, committed.capacity())
	before := f.adb.JournalLen()
	for i, hash := range [][]byte{first, second} {
		found, readErr := committed.contains(2, uint64(i), hash)
		require.NoError(t, readErr)
		require.True(t, found)
	}
	// At the next complete window boundary, the old entry is no longer a
	// retained link even though this component still holds its read-only account.
	found, err := committed.contains(entries+1, 0, first)
	require.NoError(t, err)
	require.False(t, found)
	afterRoot, err := f.adb.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, afterRoot)
	require.Equal(t, before, f.adb.JournalLen())
}

// The physical ring capacity accounts for a partial round and uses the
// shortest configured duration, regardless of the order of epoch entries.
// These durations are unit-test inputs, not qualification profile selections.
func TestQualR22LinkWindowAcrossRoundDurations(t *testing.T) {
	const validity = uint64(1001)
	for _, durations := range [][]uint64{{1000, 600, 800}, {600, 800, 1000}} {
		params := make([]config.ChainParametersByEpochConfig, 0, len(durations))
		for _, duration := range durations {
			params = append(params, config.ChainParametersByEpochConfig{RoundDuration: duration})
		}
		entries, err := MetaLinkWindowEntries(validity, params)
		require.NoError(t, err)
		require.EqualValues(t, 2, entries)
	}
	params := []config.ChainParametersByEpochConfig{{RoundDuration: 1000}, {RoundDuration: 600}}
	entries, err := MetaLinkWindowEntries(1200, params)
	require.NoError(t, err)
	require.EqualValues(t, 2, entries)
}
