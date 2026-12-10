package drwa

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/stretchr/testify/require"
)

// qualClaudeR31D01ReplaceMembers keeps every field of an exact public body,
// including its stable set ID and scoped owner, and replaces only the roster
// with ephemeral test keys. The body hash therefore differs.
func qualClaudeR31D01ReplaceMembers(t *testing.T, c *registrationRecords, raw []byte) []byte {
	t.Helper()
	fields, err := c.unframeBatch(true, raw, 9)
	require.NoError(t, err)
	require.Equal(t, qualRecordFrame(fields...), raw)
	members := make([][]byte, 5)
	keygen := signing.NewKeyGenerator(ed25519.NewEd25519())
	for i := range members {
		_, public := keygen.GeneratePair()
		members[i], err = public.ToByteArray()
		require.NoError(t, err)
	}
	fields[5] = qualRecordFrame(members...)
	return qualRecordFrame(fields...)
}

// D01-11 and D01-13: the P2 (C01) selection admits only the exact reviewed
// public pair. A body with the pinned programme, owner and stable set ID but
// a different roster is a different body hash. Everything else in the
// assessment is valid, so only the body-hash conjuncts at
// d01EnrollmentAssessment.go:83 (CDA) and :85 (FCA) can refuse.
func TestQualClaudeR31D01C01SelectionPinsBodyHashes(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, syntheticC01Programme)
	raw, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
	require.NoError(t, err)
	var fixture map[string]string
	require.NoError(t, json.Unmarshal(raw, &fixture))
	cda, err := hex.DecodeString(fixture["cda"])
	require.NoError(t, err)
	fca, err := hex.DecodeString(fixture["fca"])
	require.NoError(t, err)

	exact, err := w.producer.enrollmentBody(cda, fca)
	require.NoError(t, err)
	require.True(t, matchesD01AssessmentSelection(exact))
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, exact.statement, w.admit(t, exact.statement)),
		"control: the exact reviewed pair is accepted")

	for _, tc := range []struct {
		name     string
		cda, fca []byte
	}{
		{"D01-11_cda_same_id_other_hash", qualClaudeR31D01ReplaceMembers(t, w.c, cda), fca},
		{"D01-13_fca_same_id_other_hash", cda, qualClaudeR31D01ReplaceMembers(t, w.c, fca)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := w.producer.enrollmentBody(tc.cda, tc.fca)
			require.NoError(t, err, "the substituted body is a well-formed independent pair")
			require.Equal(t, syntheticC01Programme, string(body.cda.programme))
			require.Equal(t, syntheticC01Owner, hex.EncodeToString(body.cda.owner))
			require.Equal(t, syntheticC01CDAID, hex.EncodeToString(body.cda.id))
			require.Equal(t, syntheticC01FCAID, hex.EncodeToString(body.fca.id))
			cdaPinned := hex.EncodeToString(body.cda.hash) == syntheticC01CDAHash
			fcaPinned := hex.EncodeToString(body.fca.hash) == syntheticC01FCAHash
			require.True(t, cdaPinned != fcaPinned, "exactly one body hash differs from the pinned pair")
			proof := w.admit(t, body.statement)
			qualClaudeR31D01RequireValidAttestation(t, w.c, body.statement, proof, w.attestor)
			reads := w.source.reads
			require.ErrorIs(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), errD01Enrollment)
			require.Equal(t, reads, w.source.reads, "refused at selection, before the source is read")
		})
	}
}
