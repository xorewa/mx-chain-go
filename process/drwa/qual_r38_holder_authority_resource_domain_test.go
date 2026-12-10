package drwa

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Measurement-only projection. The retained production candidate remains
// held; this does not supply the native writer authority or its resource owner.
type r24MeasuredC01StructuralWidths struct {
	requestBytes, canonicalPreimageBytes, wrappedProofBytes, decisionBytes, pendingFinalEnvelopeBytes int
}

// Reproduce the bound independently from the exhaustive width domain, not
// the eight previously measured specimens. Content does not affect a native
// Batch's repeated bytes encoding. All variable-length fields of the selected
// initial P2/C01 projection are enumerated: token width, class, predecessor
// presence, and number of signatures. The other widths follow the exact
// selected immutable set and fixed-width grammar. No signatures are made,
// no scope is appointed, and no native operation is submitted.
func TestR38SelectedC01WriterStructuralWidthDomain(t *testing.T) {
	// Establish the fixed-width premises from the exact selected public
	// material rather than choosing an arbitrary ID or assuming a floor.
	raw, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
	require.NoError(t, err)
	var public map[string]string
	require.NoError(t, json.Unmarshal(raw, &public))
	codec, err := newAuthorityBodyCodec(sp238CEBCodec(t), authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	for _, selected := range []struct {
		label, role, id, hash string
	}{
		{"cda", scopedCDA, syntheticC01CDAID, syntheticC01CDAHash},
		{"fca", scopedFCA, syntheticC01FCAID, syntheticC01FCAHash},
	} {
		bodyRaw, err := hex.DecodeString(public[selected.label])
		require.NoError(t, err)
		body, err := codec.decode(bodyRaw)
		require.NoError(t, err)
		require.Equal(t, selected.role, string(body.role))
		require.Equal(t, selected.id, hex.EncodeToString(body.id))
		require.Equal(t, selected.hash, hex.EncodeToString(body.hash))
		require.Equal(t, syntheticC01Owner, hex.EncodeToString(body.owner))
		require.Equal(t, syntheticC01Programme, string(body.programme))
		require.Len(t, body.id, 32)
		require.Len(t, body.hash, 32)
		require.Len(t, body.owner, 32)
		require.Len(t, body.members, 5)
		require.EqualValues(t, 3, body.threshold)
		require.Len(t, body.version, 8)
		require.Zero(t, binary.BigEndian.Uint64(body.version))
		require.Empty(t, body.predecessorHash)
	}
	require.Equal(t, 17, longestTokenIdentifier)
	// Independent wire-size formula, cross-checked against the actual native
	// Batch Size for every nested list in the domain.
	frame := func(widths ...int) int {
		t.Helper()
		total := 0
		fields := make([][]byte, len(widths))
		for i, width := range widths {
			fields[i] = make([]byte, width)
			var length [binary.MaxVarintLen64]byte
			total += 1 + binary.PutUvarint(length[:], uint64(width)) + width
		}
		require.Equal(t, total, batch.New(fields...).Size())
		return total
	}
	repeat := func(width, n int) int {
		widths := make([]int, n)
		for i := range widths {
			widths[i] = width
		}
		return frame(widths...)
	}
	var maximum r24MeasuredC01StructuralWidths
	count := 0
	for ticker := 3; ticker <= 10; ticker++ {
		token := ticker + 7 // hyphen and six hexadecimal characters
		require.True(t, vmcommon.ValidateToken([]byte(strings.Repeat("A", ticker)+"-abcdef")))
		for _, row := range []struct {
			class HolderDecisionClass
			role  string
			extra []int
		}{
			{HolderEligibilityDecision, scopedCDA, []int{1, 1, 1, 1, 1, 8, 8}},
			{HolderFinancialCrimeDecision, scopedFCA, []int{1, 8}},
		} {
			scope := frame(32, 32, len(syntheticC01Programme))
			subject := len(HolderDecisionKeyPrefix) + frame(len(row.class), token, 32)
			// Both selected M199 authority identities and set hashes are
			// exactly 32 bytes, initial version 0, no set predecessor.
			kind := frame(4, 4, len("writer"), 4, len(row.role), 4, 4, 32, 32)
			preimage := frame(len(certificateBodyTag), 32, len(scopedAuthorityCertificateOperation), 8,
				len(row.role), scope, frame(subject), kind, 32, 32, 8, 32, 8, 0, 8, 8, 8)
			request := 32 + scope + subject + 32 + 32 + 32 + len(row.role) + 8
			fields := append([]int{token, 32, 8, 8, 8}, row.extra...)
			decision := frame(append(fields, 32, 8)...)
			for _, predecessor := range []int{0, 32} {
				for signers := 3; signers <= 5; signers++ {
					proof := frame(frame(32, 32, 8, 8, 8, repeat(8, signers), repeat(64, signers)))
					envelope := frame(subject, 8, predecessor, decision, 32)
					maximum.requestBytes = max(maximum.requestBytes, request)
					maximum.canonicalPreimageBytes = max(maximum.canonicalPreimageBytes, preimage)
					maximum.wrappedProofBytes = max(maximum.wrappedProofBytes, proof)
					maximum.decisionBytes = max(maximum.decisionBytes, decision)
					maximum.pendingFinalEnvelopeBytes = max(maximum.pendingFinalEnvelopeBytes, envelope)
					count++
				}
			}
		}
	}
	require.Equal(t, 96, count)
	require.Equal(t, r24MeasuredC01StructuralWidths{
		requestBytes: 371, canonicalPreimageBytes: 655, wrappedProofBytes: 486,
		decisionBytes: 162, pendingFinalEnvelopeBytes: 353,
	}, maximum)
	t.Logf("complete selected P2/C01 structural width domain: %d combinations, maxima %+v", count, maximum)
}
