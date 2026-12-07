package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

func TestShardRegistryOverlayProjectionCallbacks(t *testing.T) {
	overlay := newShardRegistryOverlay()
	empty, valid := overlay.snapshot()
	require.True(t, valid)
	require.Empty(t, empty)

	// Test-scoped labels are not token IDs and no registry mutation is run.
	note := overlay.effect("fixture-note")
	note.Apply()
	members, valid := overlay.snapshot()
	require.True(t, valid)
	require.Contains(t, members, "fixture-note")
	delete(members, "fixture-note")
	members, valid = overlay.snapshot()
	require.True(t, valid)
	require.Contains(t, members, "fixture-note")
	note.Revert()
	members, valid = overlay.snapshot()
	require.True(t, valid)
	require.Empty(t, members)
}

func TestShardRegistryOverlayReadContract(t *testing.T) {
	overlay := newShardRegistryOverlay()
	committed := map[string]struct{}{"fixture-committed": {}}
	overlay.effect("fixture-local").Apply()
	for _, item := range []struct {
		name   string
		member bool
	}{{"fixture-committed", true}, {"fixture-local", true}, {"fixture-other", false}} {
		got, err := overlay.classify(committed, item.name)
		require.NoError(t, err)
		require.Equal(t, item.member, got)
	}
	overlay.effect("fixture-local").Invalidate()
	_, valid := overlay.snapshot()
	require.False(t, valid)
	_, err := overlay.classify(committed, "fixture-other")
	require.ErrorIs(t, err, ErrClassificationUnresolved)
}

// Positive registry lifecycle on the native store: ordinary lookups and a
// successful accepted member persist through the normal commit boundary.
func TestShardRegistryJournalPositiveCommit(t *testing.T) {
	store := qualContainmentStore(t)
	registry, err := NewShardRegistry(store, 0)
	require.NoError(t, err)
	_, err = registry.ClassifyToken([]byte("PLAIN-abcdef"))
	require.ErrorIs(t, err, ErrClassificationUnresolved)
	require.NoError(t, registry.BeginExecution())
	ordinary, err := registry.ClassifyToken([]byte("PLAIN-abcdef"))
	require.NoError(t, err)
	require.False(t, ordinary)
	output, err := registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, sp222Delta("TOKEN-abcdef", 0))
	require.NoError(t, err)
	require.NotNil(t, output)
	member, err := registry.ClassifyToken([]byte("TOKEN-abcdef"))
	require.NoError(t, err)
	require.True(t, member)
	_, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	require.NoError(t, registry.BeginExecution())
	member, err = registry.ClassifyToken([]byte("TOKEN-abcdef"))
	require.NoError(t, err)
	require.True(t, member)
	ordinary, err = registry.ClassifyToken([]byte("PLAIN-abcdef"))
	require.NoError(t, err)
	require.False(t, ordinary)

	// A new projection reconstructs from the committed store. A block with
	// no registry changes subsequently retains the same membership.
	fresh, err := NewShardRegistry(store, 0)
	require.NoError(t, err)
	require.NoError(t, fresh.BeginExecution())
	member, err = fresh.ClassifyToken([]byte("TOKEN-abcdef"))
	require.NoError(t, err)
	require.True(t, member)
	_, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, fresh.Committed())
	_, err = NewShardRegistry(nil, 0)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)

	// A processing adapter that does not expose the journal capability is
	// not admitted as an owner of this projection.
	_, err = NewShardRegistry(struct{ state.AccountsAdapter }{store}, 0)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
}
