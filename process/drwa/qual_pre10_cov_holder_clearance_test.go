package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The registered F07 classes are required for the D1 reader, even where the
// detached fixture's final decision and its CEB are unchanged.
func TestQualPre10CovHolderClearanceClassAvailability(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	defer c.clock.End(ctx)
	view := views[HolderFinancialCrimeDecision]
	root, journal := qualSP224State(t, c.n.store)
	read := func() error {
		return c.a.verifyCurrentNativeHolderClearance(ctx, view.Token, view.Holder, view.CEBEpoch, view.CEBHash)
	}
	check := func() {
		t.Helper()
		after, afterJournal := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	require.NoError(t, read())
	check()
	for _, key := range []string{HolderDecisionKeyPrefix, holderProfileKeyPrefix} {
		t.Run(key, func(t *testing.T) {
			classes := c.n.imp.args.Classes
			registered, found := classes[key]
			require.True(t, found)
			delete(classes, key)
			defer func() { classes[key] = registered }()
			require.ErrorIs(t, read(), ErrHolderDecisionAdmission)
			check()
		})
		require.NoError(t, read())
		check()
	}
}
