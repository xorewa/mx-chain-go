package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// Ordinary opaque documents only, using the existing generic pending/final
// storage fixture. Compare a resumed append with an uninterrupted append;
// neither fixture represents a holder decision or an admitted native route.
func TestQualR24SP242OrdinaryWorksetResume(t *testing.T) {
	origin := []byte("fixture/ordinary/r24-workset")
	first := pendingFinalCandidate{key: []byte("fixture/ordinary/r24-document-a"), body: []byte("ordinary document a"), origin: origin}
	second := pendingFinalCandidate{key: []byte("fixture/ordinary/r24-document-b"), body: []byte("ordinary document b"), origin: origin}
	frame := func(c pendingFinalCandidate) []byte {
		return qualRecordFrame(c.key, make([]byte, 8), nil, c.body, c.origin)
	}
	digest := func(c pendingFinalCandidate) []byte { return blake2b.NewBlake2b().Compute(string(frame(c))) }
	appendDocument := func(f *qualPendingFinalFixture, c pendingFinalCandidate) {
		f.h.expected = frame(c)
		require.NoError(t, f.r.stage(c))
	}
	readDocument := func(f *qualPendingFinalFixture, c pendingFinalCandidate, present bool) {
		key, err := f.r.key("pending", c.key)
		require.NoError(t, err)
		data, err := f.r.read(key)
		require.NoError(t, err)
		item, err := f.r.key("item", c.origin, c.key)
		require.NoError(t, err)
		commitment, err := f.r.read(item)
		require.NoError(t, err)
		if present {
			require.Equal(t, frame(c), data)
			require.Equal(t, digest(c), commitment)
		} else {
			require.Empty(t, data)
			require.Empty(t, commitment)
		}
		final, finalDigest, err := f.r.final(c.key)
		require.NoError(t, err)
		require.Empty(t, final)
		require.Empty(t, finalDigest)
	}
	var referenceRoot []byte
	for _, resume := range []bool{false, true} {
		f := qualPendingFinalNew(t)
		appendDocument(f, first)
		f.s = qualSP224Reopen(t, f.s)
		f.h.s = f.s
		f.reopen(t)
		before, journal := qualSP224State(t, f.s)
		appendDocument(f, second)
		if resume {
			// An ordinary caller discards the staged append before committing.
			require.NoError(t, f.s.RevertToSnapshot(journal))
			after, afterJournal := qualSP224State(t, f.s)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			readDocument(f, first, true)
			readDocument(f, second, false)
			order, err := f.r.originItems(origin)
			require.NoError(t, err)
			require.Equal(t, [][]byte{digest(first)}, order)
			f.s = qualSP224Reopen(t, f.s)
			f.h.s = f.s
			f.reopen(t)
			appendDocument(f, second)
		}
		f.s = qualSP224Reopen(t, f.s)
		f.h.s = f.s
		f.reopen(t)
		root, finalJournal := qualSP224State(t, f.s)
		require.Zero(t, finalJournal)
		if !resume {
			referenceRoot = root
		} else {
			require.Equal(t, referenceRoot, root)
		}
		readDocument(f, first, true)
		readDocument(f, second, true)
		order, err := f.r.originItems(origin)
		require.NoError(t, err)
		require.Equal(t, [][]byte{digest(first), digest(second)}, order)
		appendDocument(f, second)
		after, afterJournal := qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, finalJournal, afterJournal)
		require.Zero(t, f.h.observations)
	}
}
