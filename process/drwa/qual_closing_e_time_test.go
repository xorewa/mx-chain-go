package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/stretchr/testify/require"
)

// Closing item of SP2-31: "Every covered transition runs at evaluated header
// time 1". Here the block's evaluated header time itself is varied, with the
// approvals bound to that time: the registration is admitted while the header
// time is at or before the decision's validity bound and at or before the
// intent's expiry, and refused one unit after either, with nothing written.
func TestQualClosingEAdmissionBoundsAgainstTheHeaderTime(t *testing.T) {
	for _, c := range []struct {
		name                   string
		at, validUntil, expiry uint64
		refused                error
	}{
		{name: "well before both bounds", at: 50, validUntil: 200, expiry: 1000},
		{name: "one before the decision's bound", at: 199, validUntil: 200, expiry: 1000},
		{name: "at the decision's bound", at: 200, validUntil: 200, expiry: 1000},
		{name: "one after the decision's bound", at: 201, validUntil: 200, expiry: 1000, refused: errScopedAdmission},
		{name: "long after the decision's bound", at: 900, validUntil: 200, expiry: 1000, refused: errScopedAdmission},
		{name: "at the intent's expiry", at: 1000, validUntil: 5000, expiry: 1000},
		{name: "one after the intent's expiry", at: 1001, validUntil: 5000, expiry: 1000, refused: errInvalidRegistrationRecord},
		{name: "the fixture's own time and expiry", at: 1, validUntil: 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := qualSP231NewAt(t, c.validUntil, true, c.at, c.expiry)
			created := 0
			root, journal := w.state()
			err := w.register(&created)
			if c.refused == nil {
				require.NoError(t, err)
				require.Equal(t, 1, created)
				require.Equal(t, "CONSUMED", w.intentStatus())
				return
			}
			require.ErrorIs(t, err, c.refused)
			require.Zero(t, created, "the native creator was not called")
			after, afterJournal := w.state()
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			require.Equal(t, "OPEN", w.intentStatus())
		})
	}
}

// Section 4.1, L2400-2403: "If the intent-bound admission decision expires
// while the token is still zero-supply/no-operational-role BootstrapDeny,
// activation likewise denies". The token is registered while the decision is
// valid; activation is then attempted in a block at a later header time.
func TestQualClosingEActivationAfterTheDecisionExpired(t *testing.T) {
	for _, c := range []struct {
		name    string
		at      uint64
		refused bool
	}{
		// Limit: activation at a later block time before the bound is not shown
		// here. The governed-action fixture of the activation tests admits
		// initialization at block time one only, so a later block reaches the
		// admission check (the refusals below) but cannot complete a positive
		// activation in this world. The positive activation at block time one
		// is TestQualSP231ActivationWithdrawalFirst.
		{name: "one after the decision's bound", at: 201, refused: true},
		{name: "long after", at: 900, refused: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := qualSP231NewAt(t, 200, true, 100, 1000)
			created := 0
			require.NoError(t, w.register(&created))
			// The next block has the later header time; the activation helper
			// commits the registration's block and builds its owners again.
			w.f.end()
			_, w.f.end = qualT42Install(t, w.f.hook, core.MetachainShardId, c.at)
			w.at = c.at
			x := w.activation(true)
			deny := qualRegistryValue(t, w.f.store, registrationActivationPrefix+qualSP231Token)
			activateErr, asked := w.activate(x)
			if !c.refused {
				require.NoError(t, activateErr)
				require.NotEqual(t, deny, qualRegistryValue(t, w.f.store, registrationActivationPrefix+qualSP231Token))
				return
			}
			require.ErrorIs(t, activateErr, errScopedAdmission)
			require.Zero(t, asked, "the activation host is not asked")
			require.Equal(t, deny, qualRegistryValue(t, w.f.store, registrationActivationPrefix+qualSP231Token), "the token stays BootstrapDeny")
		})
	}
}
