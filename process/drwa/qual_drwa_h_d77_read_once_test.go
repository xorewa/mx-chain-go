package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// DEFECTS item 77: the current-local reader re-read every key of its view
// after each step of a resolution (the CEB pointer and body and every
// dependency material, once per dependency), so the reads of one call grew
// with the square of the reference count. A view now keeps its store's native
// stamp (root hash and journal length, as verifyReadOnlyNativeState relies on
// them); while it holds nothing is read again, and any change of the store -
// a save, a same-value save, a revert - re-reads every key and refuses a
// changed one exactly as before.

// qualD77CountingStore counts the reads of each key through the reader's store.
type qualD77CountingStore struct {
	state.AccountsAdapter
	reads map[string]int
}

type qualD77CountingAccount struct {
	state.UserAccountHandler
	reads map[string]int
}

func (a *qualD77CountingAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	a.reads[string(key)]++
	return a.UserAccountHandler.RetrieveValue(key)
}

func (s *qualD77CountingStore) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil {
		return nil, err
	}
	return &qualD77CountingAccount{account.(state.UserAccountHandler), s.reads}, nil
}

func (s *qualD77CountingStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.AccountsAdapter.GetExistingAccount(address))
}

func (s *qualD77CountingStore) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.AccountsAdapter.LoadAccount(address))
}

// qualD77Reader is the fixture of qual_drwa_current_local_dependencies_test.go
// with its reader over a counting store.
func qualD77Reader(t *testing.T) (*qualCurrentLocalFixture, *qualD77CountingStore) {
	t.Helper()
	f := qualCurrentLocalNew(t)
	counting := &qualD77CountingStore{AccountsAdapter: f.store, reads: map[string]int{}}
	var err error
	f.r, err = newCurrentLocalDependencies(counting, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 10, f.host)
	require.NoError(t, err)
	return f, counting
}

func (f *qualCurrentLocalFixture) viewKeys() [][]byte {
	return append([][]byte{f.pointerKey, f.bodyKey}, f.keys...)
}

func TestQualDRWAD77TheReaderReadsEachKeyOnceWhenTheStoreDoesNotChange(t *testing.T) {
	f, counting := qualD77Reader(t)
	view, err := f.resolve()
	require.NoError(t, err)
	require.NotNil(t, view)
	for _, key := range f.viewKeys() {
		require.Equal(t, 1, counting.reads[string(key)], "%q: read once", key)
	}
	require.Len(t, counting.reads, 7, "the pointer, the body and the five materials, nothing else")
	require.Equal(t, 5, f.host.calls["dependency"])

	// A later check of the same view with the store unchanged reads nothing.
	require.NoError(t, f.r.unchanged(view))
	for _, key := range f.viewKeys() {
		require.Equal(t, 1, counting.reads[string(key)], "%q: not read again", key)
	}
}

func TestQualDRWAD77AChangedStoreIsReadAgainInFull(t *testing.T) {
	cases := map[string]struct {
		write  func(f *qualCurrentLocalFixture)
		refuse bool
	}{
		// A save of a key outside the view: the stamp changes, every key of
		// the view is read again once, they all hold, the resolution goes on.
		"an unrelated key saved": {write: func(f *qualCurrentLocalFixture) {
			qualRecordPut(t, f.store, []byte(currentLocalDependencyPrefix+"unrelated"), []byte("unrelated"))
		}},
		// A same-value save of a view key leaves the root as it was but takes
		// a journal entry: the stamp changes and every key is read again.
		"a view key saved with its own value": {write: func(f *qualCurrentLocalFixture) {
			qualRecordPut(t, f.store, f.keys[0], f.materials[0])
		}},
		// A view key saved with other bytes: read again and refused.
		"a view key changed": {write: func(f *qualCurrentLocalFixture) {
			qualRecordPut(t, f.store, f.keys[0], []byte("changed after validation"))
		}, refuse: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f, counting := qualD77Reader(t)
			f.host.hooks["dependency"] = func() {
				if f.host.calls["dependency"] == 3 {
					c.write(f)
				}
			}
			view, err := f.resolve()
			if c.refuse {
				require.ErrorIs(t, err, errCurrentLocalDependency)
				require.Nil(t, view)
				require.Equal(t, 2, counting.reads[string(f.keys[0])], "the changed key was read again")
				require.Equal(t, 3, f.host.calls["dependency"], "refused at the check after the write")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, view)
			for _, key := range f.viewKeys() {
				require.Equal(t, 2, counting.reads[string(key)], "%q: read once, then once again after the change", key)
			}
			// The stamp was refreshed: an unchanged store reads nothing more.
			require.NoError(t, f.r.unchanged(view))
			for _, key := range f.viewKeys() {
				require.Equal(t, 2, counting.reads[string(key)], "%q", key)
			}
			require.True(t, bytes.Equal(view.materials[2], f.materials[0]))
		})
	}
}

// The root half of the stamp (Lane S's pre-check probe, 30 November 2026): a
// view key changed so that the store's journal is back at the stamp's length
// - an uncommitted save before the resolution, then, during it, a revert
// below the stamp and a save of a view key with other bytes. Only the root
// shows the change; the view key is read again and refused.
func TestQualDRWAD77AChangeTheJournalLengthDoesNotShowIsRefused(t *testing.T) {
	f, counting := qualD77Reader(t)
	start := f.store.JournalLen()
	qualRecordPut(t, f.store, []byte(currentLocalDependencyPrefix+"before"), []byte("before"))
	before := f.store.JournalLen()
	per := before - start
	require.Positive(t, per)
	f.host.hooks["dependency"] = func() {
		if f.host.calls["dependency"] == 3 {
			require.NoError(t, f.store.RevertToSnapshot(before-per))
			qualRecordPut(t, f.store, f.keys[0], []byte("changed after validation"))
			require.Equal(t, before, f.store.JournalLen(), "the journal is back at the stamp's length")
		}
	}
	view, err := f.resolve()
	require.ErrorIs(t, err, errCurrentLocalDependency, "a changed view key is refused")
	require.Nil(t, view)
	require.Equal(t, 2, counting.reads[string(f.keys[0])], "the changed key was read again")
}
