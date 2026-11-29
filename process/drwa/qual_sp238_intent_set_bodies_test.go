package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// An OPEN intent whose proposed programme authority sets, or whose admission
// decision, are not what a registration needs (planted: the intent's own admission reads the same
// bodies before it is retained). A registration of it, with the three
// certificates signed over that intent, is an ordinary denial before the
// creator runs and the intent stays OPEN as it was. The unchanged intent
// registers (control).
func TestQualSP238RegistrationOfAnIntentWithUnusableProposedSets(t *testing.T) {
	control := sp238RegistrationNew(t, 1000, nil)
	control.install()
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)

	hashOf := func(body []byte) []byte {
		return qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body))
	}
	for label, change := range map[string]func(r *sp238Registration, intent [][]byte){
		"no Program Administration set among the proposed": func(r *sp238Registration, intent [][]byte) {
			intent[11] = qualRecordFrame(r.ctx.admission.body)
			intent[12] = qualRecordFrame(r.ctx.admission.bodyHash)
		},
		"the Program Administration set twice": func(r *sp238Registration, intent [][]byte) {
			intent[11] = qualRecordFrame(r.ctx.pa.body, r.ctx.pa.body)
			intent[12] = qualRecordFrame(r.ctx.pa.bodyHash, r.ctx.pa.bodyHash)
		},
		"a Program Administration set of another programme": func(r *sp238Registration, intent [][]byte) {
			body := qualA38Split(r.ctx.pa.body)
			binding := qualA38Split(body[6])
			binding[2] = []byte("another-programme")
			body[6] = qualRecordFrame(binding...)
			other := qualRecordFrame(body...)
			intent[11] = qualRecordFrame(r.ctx.admission.body, other)
			intent[12] = qualRecordFrame(r.ctx.admission.bodyHash, hashOf(other))
		},
		"a proposed body that is no set body, under its own hash": func(r *sp238Registration, intent [][]byte) {
			garbage := qualRecordFrame([]byte("not"), []byte("a"), []byte("set"))
			intent[11] = qualRecordFrame(r.ctx.admission.body, garbage)
			intent[12] = qualRecordFrame(r.ctx.admission.bodyHash, hashOf(garbage))
		},
		"a proposed set under another body's hash": func(r *sp238Registration, intent [][]byte) {
			intent[12] = qualRecordFrame(r.ctx.admission.bodyHash, r.ctx.admission.bodyHash)
		},
		"more hashes than bodies": func(r *sp238Registration, intent [][]byte) {
			intent[12] = qualRecordFrame(r.ctx.admission.bodyHash, r.ctx.pa.bodyHash, r.ctx.pa.bodyHash)
		},
		// The intent's admission decision in its six fields, but not this
		// intent's decision.
		"a decision that names another issuer": func(r *sp238Registration, intent [][]byte) {
			decision := qualA38Split(intent[10])
			decision[1] = bytes.Repeat([]byte{7}, 32)
			intent[10] = qualRecordFrame(decision...)
		},
		"a decision whose expiry is not eight bytes": func(r *sp238Registration, intent [][]byte) {
			decision := qualA38Split(intent[10])
			decision[5] = decision[5][:7]
			intent[10] = qualRecordFrame(decision...)
		},
		"a decision of a scope of another programme": func(r *sp238Registration, intent [][]byte) {
			decision := qualA38Split(intent[10])
			scope := qualA38Split(decision[0])
			scope[2] = []byte("another-programme")
			decision[0] = qualRecordFrame(scope...)
			intent[10] = qualRecordFrame(decision...)
		},
		"a decision of a scope of another network": func(r *sp238Registration, intent [][]byte) {
			decision := qualA38Split(intent[10])
			scope := qualA38Split(decision[0])
			scope[0] = []byte("another-domain")
			decision[0] = qualRecordFrame(scope...)
			intent[10] = qualRecordFrame(decision...)
		},
		"a decision with no version": func(r *sp238Registration, intent [][]byte) {
			decision := qualA38Split(intent[10])
			decision[2] = nil
			intent[10] = qualRecordFrame(decision...)
		},
	} {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) { change(r, intent) })
			r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
			r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
			r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
		})
		r.install()
		before := r.stored()
		require.NotEmpty(t, before, label)
		code, err := r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Zero(t, r.count(), label)
		require.Empty(t, r.w.candidate.view.added, label)
		require.Equal(t, before, r.stored(), label)
	}
}
