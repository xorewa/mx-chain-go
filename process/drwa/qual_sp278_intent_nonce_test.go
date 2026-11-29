package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-78 / SP2-38, entry 18 D-3 for the registration certificates (owner
// entry 57.3): they have no nonce field; they name intent_id, which is the
// hash over network, issuer, programme, intent_nonce and the body digest, and
// the verifier recomputes it from the intent body it is given. This test shows
// the commitment: for another intent nonce, all else equal, no certificate of
// the three verifies — neither against the intent the signers named (its
// identity no longer matches its body) nor against the other intent.
func TestQualSP278RegistrationCertificatesCommitToTheIntentNonce(t *testing.T) {
	c, ctx, keys := qualR3Fixture(t, 200)
	ctx.at = 50
	creation := qualA38Bytes(t, "creation")
	admission := qualA38Envelope(qualR3Message(ctx, "REGISTER_TOKEN_ADMISSION", 10, 90), keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
	possession := qualA38Envelope(qualR3Message(ctx, "PROGRAM_ADMINISTRATION", 10, 90), keys["PROGRAM_ADMINISTRATION"], 0, 2, 4)
	independent := qualA38Envelope(qualA38Message(t, ctx, 10, 90), keys["REGISTER_TOKEN"], 0, 2, 4)
	all := func(label string, want func(error)) {
		want(c.verifyAuthorityCertificate(admission, creation, ctx, "REGISTER_TOKEN_ADMISSION"))
		want(c.verifyAuthorityCertificate(possession, creation, ctx, "PROGRAM_ADMINISTRATION"))
		want(c.verifyIndependent(independent, creation, ctx))
	}
	all("the intent the signers named", func(err error) { require.NoError(t, err) })

	// The same intent with another nonce and nothing else changed.
	fields := qualA38Split(ctx.intentBody)
	require.NotEmpty(t, fields[3])
	fields[3] = append([]byte{}, fields[3]...)
	fields[3][len(fields[3])-1] ^= 1
	signedID, signedHash := ctx.intentID, ctx.intentHash
	ctx.intentBody = qualRecordFrame(fields...)
	all("the named identity with a body of another nonce", func(err error) { require.Error(t, err) })
	// Its own identity: a different intent, for which nothing was signed.
	ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
	ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, fields[3], ctx.intentHash))
	require.NotEqual(t, signedID, ctx.intentID)
	require.NotEqual(t, signedHash, ctx.intentHash)
	all("the other intent", func(err error) { require.Error(t, err) })
	// Control: certificates signed for the other intent verify for it.
	admission = qualA38Envelope(qualR3Message(ctx, "REGISTER_TOKEN_ADMISSION", 10, 90), keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
	possession = qualA38Envelope(qualR3Message(ctx, "PROGRAM_ADMINISTRATION", 10, 90), keys["PROGRAM_ADMINISTRATION"], 0, 2, 4)
	independent = qualA38Envelope(qualA38Message(t, ctx, 10, 90), keys["REGISTER_TOKEN"], 0, 2, 4)
	all("fresh certificates for the other intent", func(err error) { require.NoError(t, err) })
}
