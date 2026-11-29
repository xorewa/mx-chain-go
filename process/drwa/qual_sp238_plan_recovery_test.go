package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238Plans is a world holding two intents of one programme that differ in
// their closure plan only: the fixture's (old) and a fresh one (fresh).
type sp238Plans struct {
	oldID, oldBody, freshID, freshBody []byte
	oldPlan, freshPlan                 string
}

func sp238IntentKey(id []byte) []byte { return append([]byte(registrationIntentPrefix), id...) }

// sp238FreshPlan derives, from the world's seeded intent, the intent of the
// other closure plan - another body, another digest, another identifier -
// and makes it the world's context with the three certificates signed over
// it. Nothing is stored: the caller plants what its state needs.
func sp238FreshPlan(t *testing.T, r *sp238Registration) *sp238Plans {
	t.Helper()
	p := &sp238Plans{oldID: bytes.Clone(r.ctx.intentID), oldBody: bytes.Clone(r.ctx.intentBody)}
	intent := qualA38Split(r.ctx.intentBody)
	p.oldPlan = string(intent[13])
	p.freshPlan = "preserve-and-close"
	if p.oldPlan == p.freshPlan {
		p.freshPlan = "burn-and-retire"
	}
	intent[13] = []byte(p.freshPlan)
	r.ctx.intentBody = qualRecordFrame(intent...)
	r.ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), r.ctx.intentBody))
	r.ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), r.ctx.network, r.ctx.issuer, r.ctx.programme, intent[3], r.ctx.intentHash))
	p.freshID, p.freshBody = bytes.Clone(r.ctx.intentID), bytes.Clone(r.ctx.intentBody)
	require.NotEqual(t, p.oldID, p.freshID, "another plan is another intent")
	r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
	r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
	r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
	return p
}

// K.13 K37, for an intent that was not yet used: another closure plan needs a
// fresh intent with its own retention, the old intent leaves by its own
// cancellation, and the fresh one has its own registration. Nothing is
// edited and nothing is reused. Each step is its own transaction through the
// processor, on the state the step before leaves (planted for the next
// world, in the exact form the step before was shown to write).
//
// NOT shown, because the product has no such operation: the same recovery
// for an intent already consumed by a registered token (cancellation of the
// registered token, owner entries 40.3 and 57).
func TestQualSP238AnotherClosurePlanNeedsAFreshIntent(t *testing.T) {
	// 1. The fresh intent is retained beside the old one, at its own price.
	var plans *sp238Plans
	r := sp238IntentNew(t, 0, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, sp238IntentKey(r.ctx.intentID), qualRecordFrame(r.ctx.intentBody, []byte("OPEN"), nil))
		plans = sp238FreshPlan(t, r)
	})
	r.install()
	// Each world has its own sender, so each world's intents are its own
	// bytes: the records are always derived from that world's plans.
	open := func(body []byte) []byte { return qualRecordFrame(body, []byte("OPEN"), nil) }
	oldOpen, freshOpen := open(plans.oldBody), open(plans.freshBody)
	require.Equal(t, oldOpen, r.system(sp238IntentKey(plans.oldID)))
	require.Empty(t, r.system(sp238IntentKey(plans.freshID)))
	count, size := r.budget()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, freshOpen, r.system(sp238IntentKey(plans.freshID)), "the fresh intent, OPEN")
	require.Equal(t, oldOpen, r.system(sp238IntentKey(plans.oldID)), "the old intent is not edited")
	afterCount, afterSize := r.budget()
	require.Equal(t, count+1, afterCount, "its own retained record")
	require.Equal(t, size+uint64(len(registrationIntentPrefix)+len(plans.freshID)+len(freshOpen)), afterSize, "at its full size: nothing is waived")

	// The fresh intent at a price the call does not carry is not retained.
	r = sp238IntentNew(t, 0, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, sp238IntentKey(r.ctx.intentID), qualRecordFrame(r.ctx.intentBody, []byte("OPEN"), nil))
		plans = sp238FreshPlan(t, r)
	})
	r.install()
	r.w.candidate.ingress.args.IntentGas = 1 << 40
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, r.system(sp238IntentKey(plans.freshID)))

	// 2. The old intent leaves by its own cancellation; the fresh one stays.
	w := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
		old := *w.ctx
		plans = sp238FreshPlan(t, w.sp238Registration)
		sp238Put(t, accounts, sp238IntentKey(plans.freshID), open(plans.freshBody))
		// The world's transaction cancels the OLD intent.
		*w.ctx = old
	})
	w.armCancellation(3000000)
	code, err = w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	oldCancelled := qualRecordFrame(plans.oldBody, []byte("CANCELLED"), nil)
	require.Equal(t, oldCancelled, w.system(sp238IntentKey(plans.oldID)))
	require.Equal(t, open(plans.freshBody), w.system(sp238IntentKey(plans.freshID)), "the fresh intent is untouched")

	// 3. The fresh intent's own registration; the old one stays CANCELLED.
	r = sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, sp238IntentKey(r.ctx.intentID), qualRecordFrame(r.ctx.intentBody, []byte("CANCELLED"), nil))
		plans = sp238FreshPlan(t, r)
		sp238Put(t, accounts, sp238IntentKey(plans.freshID), open(plans.freshBody))
	})
	r.install()
	oldCancelled = qualRecordFrame(plans.oldBody, []byte("CANCELLED"), nil)
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.EqualValues(t, 1, r.count())
	fresh := qualA38Split(r.system(sp238IntentKey(plans.freshID)))
	require.Equal(t, "CONSUMED", string(fresh[1]))
	require.Equal(t, plans.freshBody, fresh[0])
	token := fresh[2]
	require.Equal(t, qualRecordFrame(token, plans.freshID, r.ctx.intentHash, plans.freshBody, ReservedManagerAddress()),
		r.system(append([]byte(registrationAssociationPrefix), token...)), "the token is the fresh intent's")
	require.Equal(t, oldCancelled, r.system(sp238IntentKey(plans.oldID)), "the cancelled intent is not reused")

	// No edit: the old identifier holding the other plan's body is not an
	// intent (the identifier commits to the body), and registers nothing.
	r = sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		old := bytes.Clone(r.ctx.intentID)
		plans = sp238FreshPlan(t, r)
		sp238Put(t, accounts, sp238IntentKey(old), open(plans.freshBody))
		r.ctx.intentID = old
	})
	r.install()
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count())

	// No reuse: the cancelled old intent does not register, whatever is
	// certified over it.
	r = sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, sp238IntentKey(r.ctx.intentID), qualRecordFrame(r.ctx.intentBody, []byte("CANCELLED"), nil))
	})
	r.install()
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count())
}
