package drwa

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	trieTest "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// Exercise only ordinary retained trie data, including the current-epoch
// adapter and refused writes. These observations do not create membership,
// an original association, or a protected-state proof.
func TestQualR57CoverageHeldOrdinaryTrie(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	codec := sp238Gate(t, store).codec
	address := bytes.Repeat([]byte{17}, 32)
	key, value := []byte("ordinary key"), []byte("ordinary value")
	account, err := store.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(t, store.SaveAccount(account))
	_, err = store.Commit()
	require.NoError(t, err)
	store = qualSP224Reopen(t, store)
	account, err = store.GetExistingAccount(address)
	require.NoError(t, err)
	proof, _, err := account.(state.UserAccountHandler).DataTrie().(common.Trie).GetProof(key)
	require.NoError(t, err)
	require.NotEmpty(t, proof)
	raw := proof[0]
	node, err := trie.NewInterceptedTrieNode(bytes.Clone(raw), codec.hasher)
	require.NoError(t, err)
	pool, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10})
	require.NoError(t, err)
	pool.Put(node.Hash(), node, len(raw))
	root, journal := qualSP224State(t, store)
	r := &recipientHeldTrie{
		convergenceProofCache: &convergenceProofCache{nodes: map[string][]byte{}},
		pool:                  pool, hasher: codec.hasher, remaining: len(raw),
	}
	got, err := r.GetFromCurrentEpoch(node.Hash())
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.Zero(t, r.remaining)
	got[0] ^= 1
	again, err := r.Get(node.Hash())
	require.NoError(t, err)
	require.Equal(t, raw, again)
	require.Zero(t, r.remaining)
	require.ErrorIs(t, r.Put(node.Hash(), []byte("ordinary write")), ErrInvalidAccountWitness)
	again, err = r.GetFromCurrentEpoch(node.Hash())
	require.NoError(t, err)
	require.Equal(t, raw, again)
	empty := &recipientHeldTrie{convergenceProofCache: &convergenceProofCache{nodes: map[string][]byte{}},
		pool: pool, hasher: codec.hasher, remaining: len(raw) - 1}
	_, err = empty.Get(node.Hash())
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.Equal(t, len(raw)-1, empty.remaining)
	require.Empty(t, empty.nodes)
	_, err = empty.Get([]byte("not a native hash"))
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	// Ordinary absent cache read must not consume the bound.
	_, err = empty.Get(codec.hasher.Compute("ordinary absent node"))
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.Equal(t, len(raw)-1, empty.remaining)
	// A damaged ordinary cache association is refused before any detached
	// node is exposed, and leaves the actual native trie untouched.
	other := codec.hasher.Compute("ordinary unrelated node")
	pool.Put(other, node, len(raw))
	bounded := &recipientHeldTrie{convergenceProofCache: &convergenceProofCache{nodes: map[string][]byte{}},
		pool: pool, hasher: codec.hasher, remaining: len(raw)}
	corrupt, err := bounded.Get(other)
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.Nil(t, corrupt)
	require.Empty(t, bounded.nodes)
	require.Equal(t, len(raw), bounded.remaining)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualR57CoverageRetainedReadUnavailable(t *testing.T) {
	key := []byte("ordinary key")
	tracker := &trieTest.DataTrieTrackerStub{
		RetrieveValueCalled: func(got []byte) ([]byte, uint32, error) {
			require.Equal(t, key, got)
			return nil, 0, errors.New("ordinary storage unavailable")
		},
		SaveKeyValueCalled: func(_, _ []byte) error {
			t.Fatal("observation must not write")
			return nil
		},
	}
	got, err := readRetainedEmergencyItem(tracker, key, 128)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Nil(t, got)
}

// The private reader without a sealed owner is unavailable. No mock
// authority, process identity, HTTP server, or proof is introduced.
func TestQualR57CoverageRegistrationLocalUnavailable(t *testing.T) {
	s := &registrationLocalSource{database: t.TempDir()}
	ctx := context.Background()
	got, err := s.readCurrent(ctx, 3, []byte("ordinary key"), 64)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, nativeRegistrationAppliedSource{}, got)
	got, err = s.readCurrent(ctx, 0, []byte("ordinary key"), 64)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, nativeRegistrationAppliedSource{}, got)
	got, err = s.readCurrentRole(ctx, 0, []byte("ordinary key"), 64)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, nativeRegistrationAppliedSource{}, got)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	got, err = s.readCurrentRole(ctx, 0, []byte("ordinary key"), 64)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, nativeRegistrationAppliedSource{}, got)
	got, err = s.readHeldTerminal(ctx, 0, RegistrationAckReferenceSnapshot{}, 64)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, nativeRegistrationAppliedSource{}, got)
}

func TestQualR57CoverageNativeTerminalUnavailable(t *testing.T) {
	f := newSP222Node(t, 0, true).imp
	root, journal := qualSP224State(t, f.args.Accounts)
	require.ErrorIs(t, f.currentNativeDirectFTTerminal(nil, SourceReceiptCoordinates{}), ErrFinalityImport)
	require.ErrorIs(t, (*FinalityImport)(nil).currentNativeDirectFTTerminal(nil, SourceReceiptCoordinates{}), ErrFinalityImport)
	terminal, err := f.readRecipientNativeDirectFTTerminal(nil, 0, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, terminal)
	f.mut.Lock()
	item, err := f.readRecipientFreshSourceItemFromHeldTrieLocked(nil, []byte("ordinary key"))
	f.mut.Unlock()
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, item)
	acquired, err := f.readRecipientDirectFTItemsFromHeldTrie(nil, nil, nil, directFTRecordLimits{}, nil, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, acquired)
	after, afterJournal := qualSP224State(t, f.args.Accounts)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
