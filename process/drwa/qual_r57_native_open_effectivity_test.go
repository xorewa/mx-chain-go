package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// This test-only composite supplies the held canonical root owner's two
// views. No lineage ID, physical key, appointment or admissible profile is
// selected by the native host.
type qualR57TypedRequalificationRoots struct {
	*qualR41RequalificationRoots
	*qualF3RootReader
}

func (r *qualR57TypedRequalificationRoots) IsInterfaceNil() bool { return r == nil }

func TestQualR57NativeOpenTypedEffectivity(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	token, hash := f.genesis.body.token, f.genesis.hash
	facts := f.host
	legacy := &qualR41RequalificationRoots{qualRequalificationHost: facts}
	host, err := newNativeRequalificationHost(f.owner.current, facts, facts, facts, legacy)
	require.NoError(t, err)
	f.owner.host = host
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.Nil(t, q.rootCheck, "legacy-only owner cannot supply typed effectivity")
	require.ErrorIs(t, (&SetupOperations{}).verifyNativeOpenFenceOwner(q), ErrSetupOpenFence)
	got, err := host.ReadVerifiedRootEffectivity(token, 1, hash)
	require.Equal(t, ErrRootEffectivity, err)
	require.Equal(t, RootEffectivitySnapshot{}, got)

	snapshot := qualF3RootSnapshot()
	snapshot.Token, snapshot.Epoch, snapshot.CEBHash = token, 1, hash
	snapshot.Required, snapshot.Reads = snapshot.Required[:1], snapshot.Reads[:1]
	typed := &qualF3RootReader{snapshot: snapshot}
	roots := &qualR57TypedRequalificationRoots{legacy, typed}
	host, err = newNativeRequalificationHost(f.owner.current, facts, facts, facts, roots)
	require.NoError(t, err)
	f.owner.host = host
	q, err = NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.NotNil(t, q.rootCheck)
	require.Same(t, host, q.rootCheck.reader, "the existing host owns both reads")
	before, journal := f.node.root(), f.node.store.JournalLen()

	require.NoError(t, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	require.Equal(t, 1, typed.reads)
	require.Equal(t, token, typed.token)
	require.EqualValues(t, 1, typed.epoch)
	require.Equal(t, hash, typed.ceb)
	typed.err = errors.New("synthetic canonical history unavailable")
	got, err = host.ReadVerifiedRootEffectivity(token, 1, hash)
	require.Equal(t, typed.err, err)
	require.Equal(t, RootEffectivitySnapshot{}, got)
	require.Equal(t, ErrSetupOpenFence, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	typed.err = nil
	typed.snapshot.Required = nil
	require.Equal(t, ErrSetupOpenFence, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	typed.snapshot = snapshot
	typed.snapshot.CEBHash = []byte("other fixture CEB")
	require.Equal(t, ErrSetupOpenFence, q.VerifyNoProhibitedOwnerOrFence(token, 1, hash))
	require.Equal(t, before, f.node.root())
	require.Equal(t, journal, f.node.store.JournalLen())

	// No supplier or current store can be inferred from a partial graph.
	var absent *nativeRequalificationHost
	var absentRoots *qualR57TypedRequalificationRoots
	for _, bad := range []*nativeRequalificationHost{
		absent, {roots: absentRoots}, {roots: roots},
		{roots: roots, current: &currentLifecycleReader{}},
		{roots: roots, current: &currentLifecycleReader{boundary: &RollbackContainment{}}},
	} {
		got, err = bad.ReadVerifiedRootEffectivity(token, 1, hash)
		require.Equal(t, ErrRootEffectivity, err)
		require.Equal(t, RootEffectivitySnapshot{}, got)
	}
}
