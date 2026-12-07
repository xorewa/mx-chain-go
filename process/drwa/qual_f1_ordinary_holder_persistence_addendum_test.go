package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// Store two opaque fixture records under ordinary test identities on the
// same test origin, preserving the native ordered workset after append,
// commit/reopen, and exact idempotent repeats. Their bodies are the approved
// structural profile examples only: epoch zero and retained nonzero epoch
// three. They are not installed under holder keys, and neither staging nor
// decoding conveys a holder profile, enrollment, finality, or authority.
func TestQualF1OrdinaryPendingManifestOrderedReopen(t *testing.T) {
	f := qualPendingFinalNew(t)
	origin := []byte("fixture/ordinary/ordered-origin")
	type specimen struct {
		candidate pendingFinalCandidate
		encoded   []byte
		digest    []byte
		epoch     uint64
	}
	specimens := []specimen{
		{candidate: pendingFinalCandidate{key: []byte("fixture/ordinary/document-a"), origin: origin}, epoch: 0},
		{candidate: pendingFinalCandidate{key: []byte("fixture/ordinary/document-b"), origin: origin}, epoch: 3},
	}
	codec, err := newHolderRecordCodec(f.r.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	var expectedOrder [][]byte
	for i := range specimens {
		s := &specimens[i]
		expectedBody := qualRecordFrame([]byte{1}, binary.BigEndian.AppendUint64(nil, s.epoch))
		body, e := codec.profileBody(s.epoch)
		require.NoError(t, e)
		require.Equal(t, expectedBody, body)
		s.candidate.body = body
		s.encoded = qualRecordFrame(s.candidate.key, make([]byte, 8), nil, expectedBody, origin)
		s.digest = blake2b.NewBlake2b().Compute(string(s.encoded))
		f.h.expected = s.encoded
		require.NoError(t, f.r.stage(s.candidate))

		expectedOrder = append(expectedOrder, s.digest)
		order, e := f.r.originItems(origin)
		require.NoError(t, e)
		require.Equal(t, expectedOrder, order)
		require.Equal(t, i+1, f.h.initializations)
	}

	f.s = qualSP224Reopen(t, f.s)
	f.h.s = f.s
	f.reopen(t)
	codec, err = newHolderRecordCodec(f.r.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	before, journal := qualSP224State(t, f.s)

	order, err := f.r.originItems(origin)
	require.NoError(t, err)
	require.Equal(t, expectedOrder, order)
	// Mutating the detached DATA does not change the original native workset.
	order[0][0] ^= 1
	order, err = f.r.originItems(origin)
	require.NoError(t, err)
	require.Equal(t, expectedOrder, order)

	for _, s := range specimens {
		pk, e := f.r.key("pending", s.candidate.key)
		require.NoError(t, e)
		encoded, e := f.r.read(pk)
		require.NoError(t, e)
		require.Equal(t, s.encoded, encoded)
		require.NoError(t, f.r.decode(encoded, s.candidate.key))
		fields, e := f.r.codec.unframe(encoded, 5)
		require.NoError(t, e)
		epoch, e := codec.readProfile(fields[3])
		require.NoError(t, e)
		require.Equal(t, s.epoch, epoch)
		ik, e := f.r.key("item", origin, s.candidate.key)
		require.NoError(t, e)
		item, e := f.r.read(ik)
		require.NoError(t, e)
		require.Equal(t, s.digest, item)
		final, commitment, e := f.r.final(s.candidate.key)
		require.NoError(t, e)
		require.Empty(t, final)
		require.Empty(t, commitment)

		f.h.expected = s.encoded
		require.NoError(t, f.r.stage(s.candidate))
	}
	after, afterJournal := qualSP224State(t, f.s)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, len(specimens), f.h.initializations)
	require.Zero(t, f.h.observations)
}

// Read an ordinary opaque key from an existing native account that has no
// storage trie. This is a read-only storage observation, not any class's
// authenticated absence proof or an admission/initialization path.
func TestQualF1OrdinaryPendingReadEmptyTrie(t *testing.T) {
	store := qualContainmentStore(t)
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, store.SaveAccount(account))
	_, err = store.Commit()
	require.NoError(t, err)

	f := &qualPendingFinalFixture{s: store}
	f.h = &qualPendingFinalHost{t: t, s: store}
	f.reopen(t)
	system, err := f.r.codec.state.systemAccount()
	require.NoError(t, err)
	require.Empty(t, system.GetRootHash())

	key, err := f.r.key("pending", []byte("fixture/ordinary/unknown-document"))
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	got, err := f.r.read(key)
	require.NoError(t, err)
	require.Empty(t, got)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.Zero(t, f.h.initializations)
	require.Zero(t, f.h.observations)
}
