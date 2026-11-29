package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Part A L2400-2401: "If the intent-bound admission decision expires while
// the token is still zero-supply/no-operational-role BootstrapDeny,
// activation likewise denies". Through the real processor and the real entry:
// the same registered token, the same certificates, the programme's admission
// decision expired one millisecond before the activation's header time — an
// ordinary denial, the token stays BootstrapDeny, the registration's records
// stay, nothing of the activation is written, nothing is refreshed. With the
// decision's expiry exactly at the header time the activation takes place.
func TestQualSP238ActivationAfterTheAdmissionDecisionsExpiryIsDenied(t *testing.T) {
	const headerTime = 1000
	expired := sp238EntryNew(t, &sp238Entry{decisionExpiry: headerTime - 1})
	association := expired.value(append([]byte(registrationAssociationPrefix), expired.token...))
	intent := expired.value(append([]byte(registrationIntentPrefix), expired.r.ctx.intentID...))
	require.NotEmpty(t, association)
	require.NotEmpty(t, intent)
	expired.refused("the admission decision expired before the activation")
	require.Equal(t, association, expired.value(append([]byte(registrationAssociationPrefix), expired.token...)), "the registration remains")
	require.Equal(t, intent, expired.value(append([]byte(registrationIntentPrefix), expired.r.ctx.intentID...)), "the intent is neither reopened nor refreshed")

	atExpiry := sp238EntryNew(t, &sp238Entry{decisionExpiry: headerTime})
	code, err := atExpiry.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, "Active", string(qualA38Split(atExpiry.value(append([]byte(registrationActivationPrefix), atExpiry.token...)))[2]))
}
