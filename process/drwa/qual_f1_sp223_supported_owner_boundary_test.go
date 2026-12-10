package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The common row-owned host and presenter accept the existing bootstrap
// fixture. Other family owners must be supplied by their owning rows: a
// defined family name alone is not an installed source. This is a local,
// labelled component check, not a later family's native qualification.
func TestQualF1SP223DefinedFamilyNeedsItsOwnSource(t *testing.T) {
	p := sp238PresentedNew(t)
	host := p.presenter.args.Host
	_, current, err := p.records.encode(p.tr)
	require.NoError(t, err)
	root := p.meta.root()
	journal := p.meta.store.JournalLen()
	checkUnchanged := func() {
		t.Helper()
		require.Equal(t, root, p.meta.root())
		require.Equal(t, journal, p.meta.store.JournalLen())
		require.Zero(t, p.credited())
	}
	require.True(t, host.HasFamilyOwner(ConvergenceFamilyBootstrap))
	require.NoError(t, host.VerifyTransition(current))
	checkUnchanged()

	pairs := sp223FamilyPhases()
	require.Len(t, pairs, 29)
	for _, pair := range pairs {
		if pair[0] == ConvergenceFamilyBootstrap {
			continue
		}
		t.Run(pair[0]+"/"+pair[1], func(t *testing.T) {
			// Existing experimental identity builder only; do not install
			// a test owner or construct another family's authority record.
			tr := p.meta.transition(pair[0], pair[1], 21, false)
			_, binding, e := p.records.encode(tr)
			require.NoError(t, e)
			require.False(t, host.HasFamilyOwner(pair[0]))
			// This is a defined, decodable phase; the missing source is
			// the reason the ownership check refuses.
			decoded, _, e := host.admitted(binding)
			require.NoError(t, e)
			require.Equal(t, pair[0], string(decoded.Family))
			require.Equal(t, pair[1], string(decoded.Phase))
			require.ErrorIs(t, host.VerifyTransition(binding), errConvergence)
			checkUnchanged()
			require.ErrorIs(t, p.presenter.Acknowledge(pair[0], pair[1], p.tr.token, 0, nil, nil, nil), ErrPhaseAcknowledgement)
			checkUnchanged()
		})
	}
	require.NoError(t, host.VerifyTransition(current))
	checkUnchanged()

	// The presenter is not simply refusing every call: the existing
	// bootstrap fixture's own acknowledgement reaches its installed source.
	a := p.shard(1, 41, nil)
	require.NoError(t, p.present(a, p.extra(a)))
	require.Equal(t, 1, p.credited())
}
