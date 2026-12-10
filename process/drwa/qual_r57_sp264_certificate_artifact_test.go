package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
)

// Independent protobuf repeated bytes field encoding: only a test oracle for
// the existing experimental Batch artifact, not a new product encoder.
func qualR57ExperimentalBatch(fields ...[]byte) []byte {
	var result []byte
	for _, field := range fields {
		result = append(result, 0x0a)
		result = binary.AppendUvarint(result, uint64(len(field)))
		result = append(result, field...)
	}
	return result
}

func qualR57ExperimentalU64(n uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, n)
}

// Use the already retained independent SP2-78 specimen identities and exact
// certificate contract at the supply receiving interface. This compares inert
// experimental serialization only; no signed authorization, live state,
// selected authority, admission or execution is established.
func TestQualR57SP264SupplyCertificateExperimentalReadback(t *testing.T) {
	fixture, set, _ := qualSP278Load(t)
	_, codec := qualRemainingCodec(t)
	h := func(s string) []byte { return qualSP278Hex(t, s) }
	network, scope := h(fixture.Scoped.Network), h(fixture.Scoped.Scope)
	token, digest := h(fixture.Supply.Token), h(fixture.Transfer.ExpectedPayload)
	nonce := fixture.Transfer.AuthorizationNonce
	before, until := fixture.Transfer.NotBefore, fixture.Transfer.Until
	policy := supplyActionPolicy{domain: network, scope: scope, digest: digest}
	// The role names, class numbering and ordered fields are the existing
	// experimental receiver contract; these are not selected class policies.
	for _, row := range []struct {
		name      string
		class     supplyAccountingClass
		classByte byte
	}{
		{"increase", supplyOrdinaryIncrease, 1},
		{"decrease", supplyOrdinaryDecrease, 2},
		{"terminal", supplyTerminalDecrease, 3},
	} {
		for _, role := range []struct{ current, expected string }{
			{scopedPA, "Program Administration Authority"},
			{scopedSA, "Supply Authority"},
		} {
			t.Run(row.name+"/"+role.expected, func(t *testing.T) {
				body := supplyActionCertificateBody(supplyActionBody{token: token, class: row.class, actionNonce: nonce}, policy, role.current, set)
				body.notBefore, body.until = HeaderMilliseconds(before), HeaderMilliseconds(until)
				expected := qualR57ExperimentalBatch(
					[]byte("DRWA/CERTIFICATE_BODY/experimental1"), network,
					[]byte("DRWA/SUPPLY_CERTIFICATE/experimental1"), qualR57ExperimentalU64(1),
					[]byte(role.expected), scope, qualR57ExperimentalBatch(token), []byte{row.classByte}, digest,
					set.id, qualR57ExperimentalU64(set.version), set.hash,
					qualR57ExperimentalU64(0), nil, qualR57ExperimentalU64(before), qualR57ExperimentalU64(until),
					qualR57ExperimentalU64(nonce))
				raw, err := encodeCertificateBody(codec, body)
				require.NoError(t, err)
				require.Equal(t, expected, raw)
				expectedDigest := blake2b.Sum256(expected)
				gotDigest, err := certificateDigest(codec, raw)
				require.NoError(t, err)
				require.Equal(t, expectedDigest[:], gotDigest)
				decoded, err := decodeCertificateBody(codec, expected)
				require.NoError(t, err)
				// Protobuf retains the explicit empty repeated field, rather
				// than the nil Go slice in the constructor's absent predecessor.
				expectDecoded := body
				expectDecoded.predecessor = []byte{}
				require.Equal(t, expectDecoded, decoded)

				// A syntactically framed body still needs to describe
				// content that the canonical certificate encoder permits.
				// Keep the independent canonical fixture as the control.
				fields, err := codec.unframeBatch(true, expected, 17)
				require.NoError(t, err)
				for _, invalid := range []struct {
					name  string
					field int
					value []byte
				}{
					{"missing purpose", 4, nil},
					{"invalid version", 3, qualR57ExperimentalU64(0)},
					{"inconsistent predecessor", 12, qualR57ExperimentalU64(1)},
				} {
					t.Run(invalid.name, func(t *testing.T) {
						changed := append([][]byte(nil), fields...)
						changed[invalid.field] = invalid.value
						rejected, e := decodeCertificateBody(codec, qualR57ExperimentalBatch(changed...))
						require.ErrorIs(t, e, errCertificate)
						require.Equal(t, certificateBody{}, rejected)
					})
				}
			})
		}
	}
}
