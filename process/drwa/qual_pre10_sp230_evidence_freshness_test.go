package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// E.14.4 and owner entry 40: the experimental freshness predicate uses the
// executed epoch, not elapsed time or a change in balance. Both observations
// use the same committed native account and consent bytes; header selection
// is a component fixture, not live canonicality or admitted programme evidence.
func TestSP230ConsentEpochFreshnessReadOnly(t *testing.T) {
	ctx := qualConsentContext(t)
	scope := qualConsentScope()
	account, err := ctx.Accounts.GetExistingAccount(scope.Address)
	require.NoError(t, err)
	owner, err := NewRollbackContainment(ctx.Accounts)
	require.NoError(t, err)
	candidate, err := NewPrivilegedConsentCandidate(ctx.Accounts, owner, scope.Domain, 32, 256, nil,
		func() uint32 { return 3 }, 10, qualConsentReferenceFixture())
	require.NoError(t, err)
	require.NoError(t, savePrivilegedConsent(ctx.Accounts, scope.Address, scope.Token, scope.Program,
		encodeExperimentalConsent(scope, account.GetNonce(), 3)))

	for _, tc := range []struct {
		name  string
		epoch uint32
		want  error
	}{
		{"exact executed epoch", 3, nil},
		{"later executed epoch", 4, ErrPrivilegedConsent},
		{"earlier executed epoch", 2, ErrPrivilegedConsent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor, witness, budget := qualConsentWitness(t, ctx, tc.epoch)
			root, err := ctx.Accounts.RootHash()
			require.NoError(t, err)
			journal := ctx.Accounts.JournalLen()
			err = candidate.ReadEvidence(qualConsentReader(t, ctx), anchor, 1, scope, witness, budget)
			require.ErrorIs(t, err, tc.want)
			after, err := ctx.Accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, ctx.Accounts.JournalLen())
		})
	}
}
