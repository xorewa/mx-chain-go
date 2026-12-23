package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// c18RootHashFault fails the failAt-th RootHash of the store (zero: none)
// and counts every call.
type c18RootHashFault struct {
	state.AccountsAdapter
	calls, failAt int
	cause         error
}

func (s *c18RootHashFault) RootHash() ([]byte, error) {
	s.calls++
	if s.calls == s.failAt {
		return nil, s.cause
	}
	return s.AccountsAdapter.RootHash()
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The authenticated source compares the store root before and after its
// read. A store fault of either root read, like every other root read of
// the load, keeps the node-local class and its cause; it is never the
// deterministic refusal of a changed root.
func TestC18R58AuthenticatedSourceRootReadsKeepNodeLocal(t *testing.T) {
	adapter, history, _, _, done := x54RootContractFixture(t, RootDrwaAuthAdmin)
	defer done()
	store, ok := adapter.prior.codec.state.accounts.(*qualNativeStore)
	require.True(t, ok)
	original := store.AccountsAdapter
	defer func() { store.AccountsAdapter = original }()

	counting := &c18RootHashFault{AccountsAdapter: original}
	store.AccountsAdapter = counting
	_, selected, err := adapter.load()
	require.NoError(t, err)
	require.Equal(t, history.selected.TransitionID, selected.TransitionID)
	positions := counting.calls
	require.GreaterOrEqual(t, positions, 2, "the source read compares the root before and after")

	for n := 1; n <= positions; n++ {
		fault := &c18RootHashFault{AccountsAdapter: original, failAt: n, cause: r57Missing()}
		store.AccountsAdapter = fault
		_, _, err = adapter.load()
		requireR57NodeLocal(t, err, "root read %d of %d", n, positions)
		require.NotErrorIs(t, err, ErrRootEffectivity, "a store fault is not the changed-root refusal")
	}
	store.AccountsAdapter = original
	_, selected, err = adapter.load()
	require.NoError(t, err)
	require.Equal(t, history.selected.TransitionID, selected.TransitionID)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A replica writer whose shard is not in the selected roster cannot write
// the initial replica fence; a store fault at any read of the initial write
// keeps the node-local class, and the write then succeeds once.
func TestC18R58ReplicaInitialRosterAndReadClass(t *testing.T) {
	n := newSP222Node(t, 0, true)
	selection, _ := x54TestOnlyRootSelection(t)
	source := &x54TestOnlyAllowReplicaSource{selection}
	require.NotContains(t, selection.selected.Shards, uint32(7))

	foreign, _ := x54ReplicaWriter(t, n.store, source, 7)
	before, journal := qualSP224State(t, n.store)
	err := foreign.WriteInitial()
	require.Same(t, ErrRootEffectivity, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	_, err = NewRootNativeReplicaWriter(ArgsRootNativeReplicaWriter{Accounts: n.store, Source: source, Shard: core.MetachainShardId})
	require.Same(t, ErrRootEffectivity, err, "the metachain holds no replica")

	replica, boundary := x54ReplicaWriter(t, n.store, source, 0)
	reads := qualR57FaultUntilSuccess(t, n.store, replica.WriteInitial, "root replica initial")
	require.Greater(t, reads, 0)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	replica, _ = x54ReplicaWriter(t, n.store, source, 0)
	require.ErrorIs(t, replica.WriteInitial(), ErrRootEffectivity, "the initial replica fence is written once")
}
