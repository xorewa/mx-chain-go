package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// These are construction-time serializer failures, not certificate
// verification or execution. Use the existing independent positive body.
func TestQualR50SP278CertificateCodecDependencies(t *testing.T) {
	fixtures, _, _ := qualSP278Load(t)
	_, codec := qualRemainingCodec(t)
	raw := qualSP278Hex(t, fixtures.Scoped.ExpectedBody)
	body, err := decodeCertificateBody(codec, raw)
	require.NoError(t, err)
	noMarshaller := *codec
	noMarshaller.marshaller = nil
	noHasher := *codec
	noHasher.hasher = nil
	for _, invalid := range []*registrationRecords{nil, &noMarshaller, &noHasher} {
		wire, err := encodeCertificateBody(invalid, body)
		require.ErrorIs(t, err, errCertificate)
		require.Nil(t, wire)
		_, err = decodeCertificateBody(invalid, raw)
		require.ErrorIs(t, err, errCertificate)
	}
	// A shorter serializer budget or a not-yet-populated body cannot
	// produce a partial successful record.
	bound := *codec
	bound.maxBytes = 1
	_, err = encodeCertificateBody(&bound, body)
	require.ErrorIs(t, err, errCertificate)
	bound.maxBytes = len(raw) - 1
	_, err = encodeCertificateBody(&bound, body)
	require.ErrorIs(t, err, errCertificate)
	_, err = decodeCertificateBody(&bound, raw)
	require.ErrorIs(t, err, errCertificate)
	_, err = encodeCertificateBody(codec, certificateBody{})
	require.ErrorIs(t, err, errCertificate)
	_, err = decodeCertificateBody(codec, nil)
	require.ErrorIs(t, err, errCertificate)
	encoded, err := encodeCertificateBody(codec, body)
	require.NoError(t, err)
	require.Equal(t, raw, encoded)
}
