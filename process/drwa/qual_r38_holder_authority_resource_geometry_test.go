package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Measure only the actual native writer/authority codec components, not an
// admitted writer, signature ceremony, transaction, fee or finalization.
// Public material is the independently approved M199 specimen; fixed-width
// signature slots are lengths only, never signatures or evidence.
func TestR38HolderAuthorityResourceGeometry(t *testing.T) {
	artifact, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
	require.NoError(t, err)
	var data map[string]string
	require.NoError(t, json.Unmarshal(artifact, &data))
	native := sp238CEBCodec(t)
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	require.NoError(t, err)
	bodyCodec, err := newAuthorityBodyCodec(native, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	// Longest native token identifier: 10 ticker letters, hyphen, 6 hex.
	require.Equal(t, 17, longestTokenIdentifier)
	domain, holder, origin := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	records := &pendingFinalRecords{codec: native}
	var maxRequest, maxPreimage, maxPacket, maxDecision, maxEnvelope int
	count := 0
	for ticker := 3; ticker <= 10; ticker++ {
		token := []byte(strings.Repeat("A", ticker) + "-abcdef")
		for i, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
			authorityRaw, e := hex.DecodeString(data[[]string{"cda", "fca"}[i]])
			require.NoError(t, e)
			authority, e := bodyCodec.decode(authorityRaw)
			require.NoError(t, e)
			require.Len(t, authority.members, 5)
			require.EqualValues(t, 3, authority.threshold)
			scope, e := native.frame(domain, authority.owner, authority.programme)
			require.NoError(t, e)
			role := string(authority.role)
			key, e := HolderDecisionKey(class, token, holder)
			require.NoError(t, e)
			for _, version := range []uint64{1, 2} {
				request := HolderDecisionRequest{Class: class, Token: token, Holder: holder, CEBEpoch: 1, Version: version}
				if version == 2 {
					request.Predecessor = bytes.Repeat([]byte{4}, 32)
				}
				body := f2ProfileDecisionBody(t, codec, request, 0, true)
				bodyFields, e := codec.fields(body, map[HolderDecisionClass]int{HolderEligibilityDecision: 14, HolderFinancialCrimeDecision: 9}[class])
				require.NoError(t, e)
				bodyFields[len(bodyFields)-1] = binary.BigEndian.AppendUint64(nil, 0)
				body, e = codec.frame(bodyFields...)
				require.NoError(t, e)
				view := HolderDecisionView{Class: class, Token: token, Holder: holder, Key: key, CEBEpoch: 1,
					CEBHash: origin, DependencyHash: domain, Version: version, Predecessor: request.Predecessor}
				w, e := codec.writerRequest(view, body, version-1, domain, scope, authority.owner, 0)
				require.NoError(t, e)
				// Same field inventory that verifyScopedAuthorityAtPlane budgets;
				// independent of its signed-proof or appointment requirements.
				requestBytes := len(w.domain) + len(w.scope) + len(w.subject) + len(w.action) + len(w.owner) + len(w.digest) + len(w.purpose) + len(w.nonce)
				proof := scopedAuthorityProof{requirement: scopedAuthorityRequirement{role, "writer", scopedCurrent},
					id: authority.id, hash: authority.hash, version: 0, notBefore: 1, until: 2}
				preimage, e := scopedAuthorityCertificate(native, w, proof, activationSet(authority))
				require.NoError(t, e)
				envelope, e := records.encode(pendingFinalCandidate{key: key, predecessor: request.Predecessor, body: body, origin: origin, version: version})
				require.NoError(t, e)
				for _, n := range []int{3, 4, 5} {
					// Native Batch encoding of the fixed-size slot widths only.
					// No signatures, authorization call, or protected mutation.
					indexWidths, signatureWidths := make([][]byte, n), make([][]byte, n)
					for j := range indexWidths {
						indexWidths[j], signatureWidths[j] = make([]byte, 8), make([]byte, 64)
					}
					indices, e := native.frame(indexWidths...)
					require.NoError(t, e)
					signatures, e := native.frame(signatureWidths...)
					require.NoError(t, e)
					packet, e := native.frame(make([]byte, len(authority.id)), make([]byte, len(authority.hash)),
						make([]byte, 8), make([]byte, 8), make([]byte, 8), indices, signatures)
					require.NoError(t, e)
					wrapped, e := native.frame(packet)
					require.NoError(t, e)
					count++
					t.Logf("C6_NATIVE_GEOMETRY token=%d %s version=%d slots=%d request=%d scope=%d subject=%d preimage=%d proof-frame=%d wrapped=%d decision=%d envelope=%d", len(token), class, version, n,
						requestBytes, len(scope), len(key), len(preimage), len(packet), len(wrapped), len(body), len(envelope))
					for _, specimen := range []struct {
						name   string
						raw    []byte
						fields int
					}{
						{"proof", wrapped, 1},
						{"preimage", preimage, 17},
						{"decision", body, len(bodyFields)},
						{"envelope", envelope, 5},
					} {
						t.Run(fmt.Sprintf("%d/%s/%d/%d/%s", ticker, class, version, n, specimen.name), func(t *testing.T) {
							r24CheckNativeCodecLimitNeighbours(t, native, specimen.raw, specimen.fields)
						})
					}
					maxPacket = max(maxPacket, len(wrapped))
				}
				maxRequest, maxPreimage = max(maxRequest, requestBytes), max(maxPreimage, len(preimage))
				maxDecision, maxEnvelope = max(maxDecision, len(body)), max(maxEnvelope, len(envelope))
			}
		}
	}
	require.Equal(t, 96, count)
	t.Logf("C6_NATIVE_MAX max request=%d preimage=%d wrapped proof=%d decision=%d pending/final envelope=%d", maxRequest, maxPreimage, maxPacket, maxDecision, maxEnvelope)
	require.Equal(t, []int{371, 655, 486, 162, 353}, []int{maxRequest, maxPreimage, maxPacket, maxDecision, maxEnvelope})
	require.LessOrEqual(t, max(maxRequest, maxPreimage, maxPacket, maxDecision, maxEnvelope), holderSyntheticRecordBytes)
}

// The configured native record codec owns this limit, not the measurement
// fixture. Re-encode the original fields at each neighbouring byte ceiling;
// compare exact wire readback and require the native rejection sentinel.
func r24CheckNativeCodecLimitNeighbours(t *testing.T, native *registrationRecords, raw []byte, count int) {
	t.Helper()
	fields, err := native.unframe(raw, count)
	require.NoError(t, err)
	root, journal := qualSP224State(t, native.state.accounts)
	for _, delta := range []int{-1, 0, 1} {
		bounded := *native
		bounded.maxBytes = len(raw) + delta
		encoded, err := bounded.frame(fields...)
		decoded, readErr := registrationBoundedFields(&bounded, raw, count, count, native.maxBytes)
		if delta < 0 {
			require.ErrorIs(t, err, errInvalidRegistrationRecord)
			require.Nil(t, encoded)
			require.ErrorIs(t, readErr, errInvalidRegistrationRecord)
			require.Nil(t, decoded)
		} else {
			require.NoError(t, err)
			require.Equal(t, raw, encoded)
			require.NoError(t, readErr)
			require.Equal(t, fields, decoded)
		}
		after, at := qualSP224State(t, native.state.accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
}
