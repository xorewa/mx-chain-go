package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Test-only failure injection at the local native path read. It cannot
// write any node or fabricate an accepted path.
type dep2Round29PathObservation struct {
	registrationApplicationPaths
	change func([]byte, [][]byte, [][]byte, error) ([]byte, [][]byte, [][]byte, error)
}

func (p *dep2Round29PathObservation) ReadRegistrationApplicationPaths(key []byte, maximum int) ([]byte, [][]byte, [][]byte, error) {
	root, a, d, err := p.registrationApplicationPaths.ReadRegistrationApplicationPaths(key, maximum)
	return p.change(root, a, d, err)
}

// Exercise a genuine pending native item with incomplete and inconsistent
// read-back observations. No protected value, authority or proof is supplied
// by the test. Neither the item nor native journal may change on refusal.
func dep2Round29PendingApplicationRefusals(t *testing.T, c *registrationAckShardApplication, header data.HeaderHandler, hash, raw []byte,
	retention *registrationAckSourceObserver) {
	t.Helper()
	root, err := c.owner.args.Accounts.RootHash()
	require.NoError(t, err)
	journal := c.owner.args.Accounts.JournalLen()
	require.Positive(t, journal)
	require.Len(t, c.items, 1)
	item := c.items[0]
	carrier, _, err := c.destination.appliedLegKey(item.effectID)
	require.NoError(t, err)
	envelope, err := carrier.decode(item.value)
	require.NoError(t, err)
	checkUnchanged := func(t *testing.T) {
		t.Helper()
		require.Nil(t, retention.selected)
		require.Zero(t, retention.releaseCalls)
		got, e := c.owner.args.Accounts.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, got)
		require.Equal(t, journal, c.owner.args.Accounts.JournalLen())
		require.Equal(t, item, c.items[0])
	}
	for _, tc := range []struct {
		name   string
		change func(*registrationFreshApplication)
	}{
		{"incorrect observed key", func(i *registrationFreshApplication) { i.key = []byte("unrelated key") }},
		{"unreadable observed value", func(i *registrationFreshApplication) { i.value = []byte("unrelated ordinary observation") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detached := registrationFreshApplication{effectID: bytes.Clone(item.effectID), key: bytes.Clone(item.key), value: bytes.Clone(item.value)}
			tc.change(&detached)
			require.ErrorIs(t, c.holdPendingItem(header, hash, raw, root, detached), ErrRegistrationAckUnavailable)
			checkUnchanged(t)
		})
	}
	t.Run("proof reader unavailable", func(t *testing.T) {
		depth := c.owner.args.RecipientProofTrieDepth
		defer func() { c.owner.args.RecipientProofTrieDepth = depth }()
		c.owner.args.RecipientProofTrieDepth = 0
		require.ErrorIs(t, c.holdPendingItem(header, hash, raw, root, item), trie.ErrInvalidLevelValue)
		checkUnchanged(t)
	})
	t.Run("native data proof unavailable", func(t *testing.T) {
		paths := c.paths
		defer func() { c.paths = paths }()
		c.paths = &dep2Round29PathObservation{registrationApplicationPaths: paths, change: func(r []byte, a, d [][]byte, e error) ([]byte, [][]byte, [][]byte, error) {
			require.NoError(t, e)
			require.Equal(t, root, r)
			require.NotEmpty(t, a)
			require.NotEmpty(t, d)
			return r, a, nil, nil
		}}
		require.ErrorIs(t, c.holdPendingItem(header, hash, raw, root, item), ErrRegistrationAckUnavailable)
		checkUnchanged(t)
	})
	t.Run("native path read failure retains local cause", func(t *testing.T) {
		cause := errors.New("test-only native registration path read unavailable")
		fault := vm.DRWALocalRecordFault("test-only registration path read", cause)
		paths := c.paths
		defer func() { c.paths = paths }()
		c.paths = &dep2Round29PathObservation{registrationApplicationPaths: paths, change: func(r []byte, a, d [][]byte, e error) ([]byte, [][]byte, [][]byte, error) {
			require.NoError(t, e)
			require.Equal(t, root, r)
			require.NotEmpty(t, a)
			require.NotEmpty(t, d)
			return nil, nil, nil, fault
		}}
		err := c.holdPendingItem(header, hash, raw, root, item)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		checkUnchanged(t)
	})
	t.Run("journal unavailable after native read", func(t *testing.T) {
		offline := errors.New("test-only journal unavailable")
		retention.refsErr = offline
		defer func() { retention.refsErr = nil }()
		require.ErrorIs(t, c.holdPendingItem(header, hash, raw, root, item), offline)
		checkUnchanged(t)
	})
	t.Run("conflicting outcome for exact native LEG", func(t *testing.T) {
		// A conflicting detached journal observation tests only refusal;
		// no actual reference is persisted or considered accepted.
		conflicting := RegistrationAckReferenceSnapshot{Consumer: bytes.Clone(envelope.legID), Token: bytes.Clone(envelope.tokenID),
			Effect: bytes.Clone(envelope.effectID), Shard: envelope.targetShard, Leg: envelope.targetShard,
			Outcome: c.owner.args.Hasher.Compute("different test-only journal observation")}
		retention.refs = []RegistrationAckReferenceSnapshot{conflicting}
		defer func() { retention.refs = nil }()
		require.ErrorIs(t, c.holdPendingItem(header, hash, raw, root, item), ErrRegistrationAckUnavailable)
		require.Equal(t, []RegistrationAckReferenceSnapshot{conflicting}, retention.refs)
		checkUnchanged(t)
	})
	t.Run("local permission lost after native read", func(t *testing.T) {
		authorize := c.authorize
		defer func() { c.authorize = authorize }()
		c.authorize = func() error { return ErrRegistrationAckUnavailable }
		require.ErrorIs(t, c.holdPendingItem(header, hash, raw, root, item), ErrRegistrationAckUnavailable)
		checkUnchanged(t)
	})
	t.Run("local authorization fault keeps class during prepare", func(t *testing.T) {
		cause := errors.New("test-only local registration role unavailable")
		fault := vm.DRWALocalRecordFault("test-only registration role", cause)
		authorize := c.authorize
		defer func() { c.authorize = authorize }()
		c.authorize = func() error { return fault }
		err := c.prepare(header, hash)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		checkUnchanged(t)
	})
	t.Run("local authorization fault keeps class after native read", func(t *testing.T) {
		cause := errors.New("test-only late registration role unavailable")
		fault := vm.DRWALocalRecordFault("test-only late registration role", cause)
		authorize := c.authorize
		defer func() { c.authorize = authorize }()
		c.authorize = func() error { return fault }
		err := c.holdPendingItem(header, hash, raw, root, item)
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		checkUnchanged(t)
	})
}
