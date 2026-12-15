package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Existing approved inert H12 preimages are used solely for structural
// encoding/readback. These are not real original transactions, admitted
// authority, historical roots or success receipts. No writer is invoked.
func TestQualF1HolderSuccessAssociationEncoding(t *testing.T) {
	base, vectors := f2HolderVectors(t)
	native := sp238SCodec(t, qualRegistrationStore(t, 0))
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: native}
	token, holder := f2HolderVectorHex(t, base["token"]), f2HolderVectorHex(t, base["wallet"])
	count := 0
	for _, v := range vectors {
		if v.Kind != "certificate_body" || v.Expected["refuse"] != nil {
			continue
		}
		var role string
		require.NoError(t, json.Unmarshal(v.Expected["role"], &role))
		class := HolderEligibilityDecision
		if role == scopedFCA {
			class = HolderFinancialCrimeDecision
		}
		ctx := f2HolderContext(base, v.Context)
		key, err := HolderDecisionKey(class, token, holder)
		require.NoError(t, err)
		body := f2HolderVectorHex(t, ctx["certified_body"])
		decision, err := codec.decision(class, body)
		require.NoError(t, err)
		origin := f2HolderVectorHex(t, ctx["origin"])
		prior := f2HolderVectorNumber(t, v.Expected["nonce"])
		var predecessor []byte
		if prior > 0 {
			predecessor = f2HolderVectorHex(t, ctx["prior_hash"])
		}
		raw, err := records.encode(pendingFinalCandidate{key: key, version: decision.version, predecessor: predecessor, body: body, origin: origin})
		require.NoError(t, err)
		digest := native.hasher.Compute(string(raw))
		sidecarKey, err := codec.holderSuccessKey(digest)
		require.NoError(t, err)
		require.Len(t, sidecarKey, 64)
		preimage, err := hex.DecodeString(v.Hex)
		require.NoError(t, err)
		// The older inert KAT set IDs are not the Owner199 fixed-width
		// material. Use a separate inert 32-byte structural specimen.
		s := nativeHolderSuccessAssociation{
			original:    native.hasher.Compute("inert original identity length only"),
			sourceShard: 1, destinationShard: 1,
			request: f2HolderVectorHex(t, v.Expected["digest"]), certificate: native.hasher.Compute(string(preimage)),
			authority: NativeHolderOriginAuthority{Purpose: []byte(role), SetID: bytes.Repeat([]byte{1}, 32),
				Version: decision.authority, Hash: f2HolderVectorHex(t, ctx["set_hash"]),
				CEBHash: f2HolderVectorHex(t, ctx["ceb_hash"]), DependencyHash: f2HolderVectorHex(t, ctx["dependency_hash"])},
		}
		encoded, err := codec.encodeHolderSuccess(s)
		require.NoError(t, err)
		require.Len(t, encoded, 265)
		parsed, err := codec.decodeHolderSuccess(encoded)
		require.NoError(t, err)
		require.Equal(t, s.original, parsed.original)
		// Structural qualification of the inert codec specimens: short
		// inputs and unavailable readback data are refused, never published.
		_, e := codec.holderSuccessKey(nil)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = codec.encodeHolderSuccess(nativeHolderSuccessAssociation{})
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = codec.decodeHolderSuccess(encoded[:len(encoded)-1])
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = codec.holderSuccessDecision(s, nil, nil)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		var decoded nativeHolderSuccessAssociation
		_, e = codec.verifyHolderSuccessRead(key, raw, digest, origin, NativeHolderSuccessRead{
			DecisionEnvelope: raw, Association: encoded[:len(encoded)-1],
		}, 1, &decoded)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.Equal(t, nativeHolderSuccessAssociation{}, decoded)

		// Detached readback must not describe an unrelated ordinary
		// execution origin or logical record.
		read := NativeHolderSuccessRead{DecisionEnvelope: raw, Association: encoded}
		_, e = codec.verifyHolderSuccessRead(key, raw, digest, native.hasher.Compute("unrelated retained origin"), read, 1)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = codec.verifyHolderSuccessRead([]byte("unrelated record"), raw, digest, origin, read, 1)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		// Structural field bounds of an independent detached codec.
		small, e := newHolderRecordCodec(native, 16)
		require.NoError(t, e)
		_, e = small.holderSuccessKey(digest)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = small.encodeHolderSuccess(s)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = small.decodeHolderSuccess(encoded)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		_, e = codec.holderSuccessDecision(s, []byte("ordinary incomplete data"), native.hasher.Compute("ordinary incomplete data"))
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		// Detached structural comparisons remain refusals with incomplete
		// retained data, or a stale version in the independent observation.
		_, e = codec.verifyHolderSuccessRead(key, raw, digest, origin, NativeHolderSuccessRead{
			DecisionEnvelope: []byte("incomplete retained data"), Association: encoded,
		}, 1)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		stale := s
		stale.authority.Version++
		_, e = codec.holderSuccessDecision(stale, raw, digest)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		actual, err := codec.verifyHolderSuccessRead(key, raw, digest, origin, NativeHolderSuccessRead{DecisionEnvelope: raw, Association: encoded}, 1, &decoded)
		require.NoError(t, err)
		require.True(t, sameHolderOriginAuthority(s.authority, actual))
		require.Equal(t, s.certificate, decoded.certificate)
		require.Equal(t, s.request, decoded.request)
		if prior == 0 {
			pk, e := codec.profileKey(holder)
			require.NoError(t, e)
			pbody, e := codec.profileBody(0)
			require.NoError(t, e)
			profile, e := records.encode(pendingFinalCandidate{key: pk, version: 1, body: pbody, origin: origin})
			require.NoError(t, e)
			// A decision-only detached read has no founding profile
			// association; the actual bounded profile bytes do not imply it.
			_, e = codec.verifyHolderSuccessRead(pk, profile, native.hasher.Compute(string(profile)), origin,
				NativeHolderSuccessRead{DecisionEnvelope: raw, Association: encoded}, 1)
			require.ErrorIs(t, e, ErrHolderDecisionAdmission)
			s.profile = native.hasher.Compute(string(profile))
			encoded, e = codec.encodeHolderSuccess(s)
			require.NoError(t, e)
			require.Len(t, encoded, 297)
			actual, e = codec.verifyHolderSuccessRead(pk, profile, s.profile, origin, NativeHolderSuccessRead{DecisionEnvelope: raw, Association: encoded}, 1)
			require.NoError(t, e)
			require.True(t, sameHolderOriginAuthority(s.authority, actual))
		}
		// Legitimate unavailable association remains a refusal.
		_, err = codec.verifyHolderSuccessRead(key, raw, digest, origin, NativeHolderSuccessRead{}, 1)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		count++
	}
	require.Equal(t, 6, count)
}

// An unavailable terminal owner cannot turn a prepared operation into success.
// This uses a normal inert account change, no manufactured holder authority
// or positive association. The original native journal rolls back the change.
func TestQualF1HolderSuccessIncompleteOriginalRollback(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	boundary, err := newNativeRollbackContainment(store)
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		account, e := store.LoadAccount(bytes.Repeat([]byte{1}, 32))
		require.NoError(t, e)
		account.(state.UserAccountHandler).IncreaseNonce(1)
		require.NoError(t, store.SaveAccount(account))
		// Only a detached incomplete local state, not an authenticated
		// receipt or a valid positive action.
		op.holderSuccessDraft = &holderNativeSuccessDraft{}
		return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, at := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Empty(t, boundary.outputs)
}
