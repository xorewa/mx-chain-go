package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Guarded submission of the setup seal and the open (owner decisions 68 and
// 70: "preserve native guarded authentication"; 72: the seal and the open are
// "subject to the same native authentication ... conditions as entry 68"):
// the issuer's original names a guardian, carries the guarded option and both
// signatures; native validation admits it, the lease binds the call to the
// transaction, and the operation finds the issuer as caller - the seal and the
// open take place exactly as from a direct original, with the same legs. The
// guardian is not the submitter.
//
// This is the metachain half. The sender's shard half (the transaction
// processor checking the transaction's guardian against the account's active
// guardian in state, before any fee or nonce) does not depend on the function
// called; it is shown for an activation original by Lane H's
// TestQualSP238GuardedActivationAgainstTheActiveGuardianInState world, not repeated
// here.
func TestQualSP238SGuardedSealAndOpenFromTheIssuerAreAdmitted(t *testing.T) {
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		closingLeaseGuardedOriginal = true
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next})
		closingLeaseGuardedOriginal = false
		tx := p.r.w.tx
		require.NotEmpty(t, tx.GuardianAddr, "%s: the original names a guardian", next)
		require.NotEmpty(t, tx.GuardianSignature, next)
		require.NotZero(t, tx.Options&2, "%s: the guarded option", next)
		require.Equal(t, p.r.ctx.issuer, tx.SndAddr, "%s: the sender is the intent's issuer", next)
		require.NotEqual(t, tx.SndAddr, tx.GuardianAddr, next)
		code, err := p.r.run()
		require.NoError(t, err, next)
		require.Equal(t, vmcommon.Ok, code, next)
		require.Equal(t, sp238SLifecycle(string(p.token), 1, next), p.lifecycle(), next)
		guardedLegs := p.legs()
		require.Len(t, guardedLegs, 3, "%s: one leg per execution shard", next)

		// The same operation from a direct original: the same legs.
		direct := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next})
		code, err = direct.r.run()
		require.NoError(t, err, next)
		require.Equal(t, vmcommon.Ok, code, next)
		directLegs := direct.legs()
		require.Len(t, directLegs, 3, next)
		for shard, leg := range guardedLegs {
			require.Equal(t, directLegs[shard].Data, leg.Data, "%s, shard %d: the same leg as from a direct original", next, shard)
		}
	}
}
