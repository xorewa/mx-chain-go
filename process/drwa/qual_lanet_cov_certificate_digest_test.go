package drwa

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/stretchr/testify/require"
)

// lanetCovCertificateHasher keeps the codec's hasher for every input except a
// framed authority certificate message, for which it breaks its own size
// contract.
type lanetCovCertificateHasher struct{ hashing.Hasher }

func (h lanetCovCertificateHasher) Compute(s string) []byte {
	if strings.Contains(s, registrationAuthorityCertificateTag) {
		return []byte{1}
	}
	return h.Hasher.Compute(s)
}

// Lane T coverage (Contract §6), taken with Lane E's agreement:
// registrationApprovalCodec.authorityCertificatePreimage's digest refusal,
// registrationApproval.go L415–418 on 11a2f259ab.
//
// Expected behaviour, fixed first: the certificate digest is the codec hasher's
// output of the framed message, accepted only at the hasher's stated size
// (registrationApprovalCodec.hash L72–81). If the hasher does not keep that
// size for the message, there is no certificate: errInvalidRegistrationRecord,
// with no message and no digest returned, for both certificate purposes.
func TestQualLanetCovCertificatePreimageRefusesADigestOfTheWrongSize(t *testing.T) {
	base, ctx, _ := qualR3Fixture(t, 100)
	creation := qualA38Bytes(t, "creation")
	for _, purpose := range []string{"REGISTER_TOKEN_ADMISSION", "PROGRAM_ADMINISTRATION"} {
		t.Run(purpose, func(t *testing.T) {
			message, digest, err := base.authorityCertificatePreimage(creation, ctx, purpose, 10, 90)
			require.NoError(t, err, "control")
			require.NotEmpty(t, message)
			require.Len(t, digest, base.codec.hasher.Size())

			codec := *base.codec
			codec.hasher = lanetCovCertificateHasher{Hasher: base.codec.hasher}
			faulty := *base
			faulty.codec = &codec
			message, digest, err = faulty.authorityCertificatePreimage(creation, ctx, purpose, 10, 90)
			require.ErrorIs(t, err, errInvalidRegistrationRecord)
			require.Nil(t, message)
			require.Nil(t, digest)
		})
	}
}
