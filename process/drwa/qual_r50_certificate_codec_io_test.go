package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// Test-scoped codec I/O failures on unmodified independent bytes. The
// dependency returns an ordinary error; no certificate is modified, signed
// or submitted, and no authority verification path is invoked.
func TestQualR50SP278CertificateCodecIOErrors(t *testing.T) {
	fixtures, _, _ := qualSP278Load(t)
	_, codec := qualRemainingCodec(t)
	raw := qualSP278Hex(t, fixtures.Scoped.ExpectedBody)
	body, err := decodeCertificateBody(codec, raw)
	require.NoError(t, err)
	incomplete := body
	incomplete.subjects = [][]byte{nil}
	_, err = encodeCertificateBody(codec, incomplete)
	require.ErrorIs(t, err, errCertificate)

	failure := errors.New("fixture serialization service unavailable")
	for _, row := range []struct {
		name                      string
		readFailure, writeFailure int
	}{
		{name: "nested read error", readFailure: 2},
		{name: "roundtrip write error", writeFailure: 3},
	} {
		t.Run(row.name, func(t *testing.T) {
			writes, reads := 0, 0
			bound := *codec
			bound.marshaller = &marshallerMock.MarshalizerStub{
				MarshalCalled: func(v interface{}) ([]byte, error) {
					writes++
					if writes == row.writeFailure {
						return nil, failure
					}
					return codec.marshaller.Marshal(v)
				},
				UnmarshalCalled: func(v interface{}, raw []byte) error {
					reads++
					if reads == row.readFailure {
						return failure
					}
					return codec.marshaller.Unmarshal(v, raw)
				},
			}
			_, err := decodeCertificateBody(&bound, raw)
			require.ErrorIs(t, err, errCertificate)
			if row.readFailure != 0 {
				require.Equal(t, row.readFailure, reads)
			}
			if row.writeFailure != 0 {
				require.Equal(t, row.writeFailure, writes)
			}
		})
	}
	again, err := decodeCertificateBody(codec, raw)
	require.NoError(t, err)
	require.Equal(t, body, again)
}
