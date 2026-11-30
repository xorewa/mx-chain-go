package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// K.13 through the real processor and the real activation entry, for the
// states and certificates that the host-level tests refuse: each is an
// ordinary denial — a user error and no processor error, nothing handed on,
// the token still BootstrapDeny of its intent, no genesis body, no current
// pointer, no lifecycle record, no class counter, the phase still pending.
//
//   - the stored intent record absent; naming another token; OPEN; CANCELLED
//     (K06, K07, K08);
//   - certificates of the token's own sets signed over another token or over
//     another intent (K26);
//   - a genesis CEB that does not decode because its closure plan and its
//     terminal-burn flag disagree, in both directions (P39, P40).
func TestQualSP238K13DenialsThroughTheActivationEntry(t *testing.T) {
	intentKey := func(e *sp238Entry) []byte { return append([]byte(registrationIntentPrefix), e.r.ctx.intentID...) }
	record := func(status string, token []byte) func(e *sp238Entry, accounts state.AccountsAdapter) {
		return func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.put(accounts, intentKey(e), qualRecordFrame(e.r.ctx.intentBody, []byte(status), token))
		}
	}
	certificates := func(change func(s *sp238Signed)) func(e *sp238Entry, good []byte) []byte {
		return func(e *sp238Entry, _ []byte) []byte {
			ctx := e.r.ctx
			a := &sp238Activation{t: e.t, w: &sp238Verifier{t: e.t, ctx: ctx, keys: e.r.keys}, token: e.token}
			s := sp238Signed{domain: ctx.network, scope: ctx.admission.scope, token: e.token, intentID: ctx.intentID,
				commitment: []byte("off-chain-evidence-commitment"), genesisHash: e.ceb.hash, notBefore: 950, until: 1040}
			change(&s)
			return qualRecordFrame(a.certificate(0, s), a.certificate(1, s), a.certificate(2, s))
		}
	}
	// A body that is the token's genesis CEB except for one field of its
	// frame, with certificates over that very body.
	body := func(change func(fields [][]byte)) func(e *sp238Entry, good []byte) []byte {
		return func(e *sp238Entry, _ []byte) []byte {
			fields := qualA38Split(e.ceb.raw)
			change(fields)
			raw := qualRecordFrame(fields...)
			return []byte(vm.DRWAActivationFunction + "@" + hexEncode(e.token) + "@" + hexEncode(raw) + "@" + hexEncode(e.certificates(qualA38Hash(raw))) + "@" + hexEncode(e.ceb.activationMaterials()))
		}
	}
	for label, e := range map[string]*sp238Entry{
		"K06 no intent record": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) { e.put(accounts, intentKey(e), nil) }},
		"K07 the intent record names another token": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			record("CONSUMED", []byte("OTHER-abcdef"))(e, accounts)
		}},
		"K08 the intent is OPEN":              {seed: record("OPEN", nil)},
		"K08 the intent is CANCELLED":         {seed: record("CANCELLED", nil)},
		"K26 certificates over another token": {frame: certificates(func(s *sp238Signed) { s.token = []byte("OTHER-abcdef") })},
		"K26 certificates over another intent": {frame: certificates(func(s *sp238Signed) {
			s.intentID = qualA38Hash([]byte("another intent"))
		})},
		"P39 burn-and-retire with the terminal-burn flag off": {plan: "burn-and-retire", rawData: body(func(fields [][]byte) {
			supply := qualA38Split(fields[8])
			supply[6] = []byte{0}
			fields[8] = qualRecordFrame(supply...)
		})},
		"P40 preserve-and-close with the terminal-burn flag on": {plan: "preserve-and-close", rawData: body(func(fields [][]byte) {
			supply := qualA38Split(fields[8])
			supply[6] = []byte{1}
			fields[8] = qualRecordFrame(supply...)
		})},
	} {
		sp238EntryNew(t, e).refused(label)
	}
}

// K25: "Same plan but another token's consumed intent — deny; plan equality
// cannot substitute for authoritative association." The world is the one that
// activates, plus a second intent of the same issuer and programme with the
// SAME closure plan, genuinely stored as consumed by another token. The
// activation of this token is presented with certificates of its own sets
// signed over that second intent's identifier. The token's own association,
// Activation record and phase are untouched, so the only thing that differs
// from the activating world is which intent the certificates name: denied,
// nothing written, and the second intent's record is left as it was.
// (The other reading of the case — the token's association pointing at an
// intent whose own record names another token — is the K07 row of the table
// above.)
func TestQualSP238ActivationWithAnotherTokensConsumedIntentOfTheSamePlanIsDenied(t *testing.T) {
	var other struct{ id, record []byte }
	e := sp238EntryNew(t, &sp238Entry{
		// The world builder calls frame before seed: the second intent is
		// made here and the certificates are signed over ITS identifier.
		frame: func(e *sp238Entry, _ []byte) []byte {
			ctx := e.r.ctx
			fields := qualA38Split(ctx.intentBody)
			plan := string(fields[13])
			fields[3] = append([]byte("second-"), fields[3]...)
			body := qualRecordFrame(fields...)
			require.Equal(t, plan, string(qualA38Split(body)[13]), "the second intent carries the same plan")
			require.Equal(t, plan, string(e.ceb.body.closurePlan), "and so does the genesis CEB")
			digest := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
			other.id = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, fields[3], digest))
			require.NotEqual(t, ctx.intentID, other.id)
			other.record = qualRecordFrame(body, []byte("CONSUMED"), []byte("OTHER-abcdef"))
			a := &sp238Activation{t: t, w: &sp238Verifier{t: t, ctx: ctx, keys: e.r.keys}, token: e.token}
			s := sp238Signed{domain: ctx.network, scope: ctx.admission.scope, token: e.token, intentID: other.id,
				commitment: []byte("off-chain-evidence-commitment"), genesisHash: e.ceb.hash, notBefore: 950, until: 1040}
			return qualRecordFrame(a.certificate(0, s), a.certificate(1, s), a.certificate(2, s))
		},
		seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.put(accounts, append([]byte(registrationIntentPrefix), other.id...), other.record)
		},
	})
	e.refused("certificates over another token's consumed intent of the same plan")
	require.Equal(t, other.record, e.value(append([]byte(registrationIntentPrefix), other.id...)), "the other intent's record is untouched")

	// The control: the same second intent stored, the certificates over the
	// token's own intent — the activation takes place.
	control := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		e.put(accounts, append([]byte(registrationIntentPrefix), other.id...), other.record)
	}})
	code, err := control.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
}
