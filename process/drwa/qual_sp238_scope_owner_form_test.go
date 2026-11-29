package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// An OPEN intent whose admission decision names a scope whose owner is not an
// address (planted: the scope rule of the admission records refuses such an
// owner, so no decision of that scope can be stored by them). A registration
// of it, with the three certificates signed over that intent, is an ordinary
// denial before the creator runs; the intent stays OPEN as it was.
func TestQualSP238RegistrationOfAnIntentWhoseScopeOwnerIsNoAddress(t *testing.T) {
	for _, length := range []int{0, 31, 33} {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) {
				decision := qualA38Split(intent[10])
				scope := qualA38Split(decision[0])
				scope[1] = make([]byte, length)
				decision[0] = qualRecordFrame(scope...)
				intent[10] = qualRecordFrame(decision...)
			})
			r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
			r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
			r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
		})
		r.install()
		before := r.stored()
		require.NotEmpty(t, before)
		code, err := r.run()
		require.NoError(t, err, "a scope owner of %d bytes", length)
		require.Equal(t, vmcommon.UserError, code, "a scope owner of %d bytes", length)
		require.Zero(t, r.count())
		require.Empty(t, r.w.candidate.view.added)
		require.Equal(t, before, r.stored())
	}
}
