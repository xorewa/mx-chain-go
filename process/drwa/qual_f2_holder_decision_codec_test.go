package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/stretchr/testify/require"
)

type f2HolderVector struct {
	Name, Kind, Hex   string
	Expected, Context map[string]json.RawMessage
}

func f2HolderVectorHex(t *testing.T, value json.RawMessage) []byte {
	t.Helper()
	var s string
	require.NoError(t, json.Unmarshal(value, &s))
	raw, err := hex.DecodeString(s)
	require.NoError(t, err)
	return raw
}

func f2HolderVectorNumber(t *testing.T, value json.RawMessage) uint64 {
	t.Helper()
	var n uint64
	require.NoError(t, json.Unmarshal(value, &n))
	return n
}

func f2HolderVectorBool(t *testing.T, value json.RawMessage) bool {
	t.Helper()
	var b bool
	require.NoError(t, json.Unmarshal(value, &b))
	return b
}

func f2HolderVectors(t *testing.T) (map[string]json.RawMessage, []f2HolderVector) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/drwa/holder-formats-vectors/vectors.json")
	require.NoError(t, err)
	var doc struct {
		Fixture map[string]json.RawMessage `json:"fixture_context"`
		Vectors []f2HolderVector
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.Vectors, 268)
	return doc.Fixture, doc.Vectors
}

func f2HolderContext(base, overrides map[string]json.RawMessage) map[string]json.RawMessage {
	ctx := make(map[string]json.RawMessage, len(base)+len(overrides))
	for k, v := range base {
		ctx[k] = v
	}
	for k, v := range overrides {
		ctx[k] = v
	}
	return ctx
}

// Only the structural subset of the inert vectors is credited here. The
// separate reviewed Python oracle checks all 268 specimens. Semantic cases
// require the native current-state owners, not these inert premise flags.
func TestQualF2HolderFormatsNativeBodyVectors(t *testing.T) {
	base, vectors := f2HolderVectors(t)
	store := qualRegistrationStore(t, 0)
	native := sp238SCodec(t, store)
	codec, err := newHolderRecordCodec(native, 2048)
	require.NoError(t, err)
	root, journal := qualSP224State(t, store)
	root = bytes.Clone(root)
	unchanged := func(t *testing.T) {
		t.Helper()
		after, at := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	structural := map[string]bool{"unmarked-stored": true, "boolean": true, "integer-width": true, "field-count": true,
		"wire-noncanonical": true, "wire-tag": true, "wire-truncated": true, "wire-length": true, "frame-size": true,
		"field-size": true, "eligibility-window": true, "token-format": true, "wallet-width": true, "zero-ceb": true,
		"zero-version": true, "hash-width": true}
	for _, v := range vectors {
		switch v.Kind {
		case "profile", "eligibility", "financial_crime":
		default:
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			defer unchanged(t)
			raw, err := hex.DecodeString(v.Hex)
			require.NoError(t, err)
			var refusal string
			if x := v.Expected["refuse"]; x != nil {
				require.NoError(t, json.Unmarshal(x, &refusal))
			}
			if v.Kind == "profile" {
				got, e := codec.readProfile(raw)
				if structural[refusal] {
					require.ErrorIs(t, e, ErrHolderDecisionAdmission)
					require.Zero(t, got)
					return
				}
				require.NoError(t, e)
				encoded, e := codec.profileBody(got)
				require.NoError(t, e)
				require.Equal(t, raw, encoded)
				if refusal == "" {
					require.Equal(t, f2HolderVectorNumber(t, v.Expected["control_epoch"]), got)
				}
				return
			}
			class := HolderEligibilityDecision
			if v.Kind == "financial_crime" {
				class = HolderFinancialCrimeDecision
			}
			d, e := codec.decision(class, raw)
			if structural[refusal] {
				require.ErrorIs(t, e, ErrHolderDecisionAdmission)
				require.Equal(t, holderDecisionRecord{}, d)
				return
			}
			require.NoError(t, e)
			require.False(t, d.eligibility.canonicalFinal)
			require.False(t, d.financialCrime.canonicalFinal)
			ctx := f2HolderContext(base, v.Context)
			if refusal == "" {
				require.Equal(t, f2HolderVectorHex(t, v.Expected["token"]), d.identity.token)
				require.Equal(t, f2HolderVectorHex(t, v.Expected["wallet"]), d.identity.holder)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["ceb_epoch"]), d.identity.cebEpoch)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["control_epoch"]), d.identity.holderControlEpoch)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["version"]), d.version)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["authority_version"]), d.authority)
				require.Equal(t, f2HolderVectorHex(t, v.Expected["commitment"]), d.commitment)
				if class == HolderEligibilityDecision {
					f := d.eligibility
					require.Equal(t, f2HolderVectorBool(t, v.Expected["may_hold"]), f.mayHold)
					require.Equal(t, f2HolderVectorBool(t, v.Expected["may_send"]), f.maySend)
					require.Equal(t, f2HolderVectorBool(t, v.Expected["may_receive"]), f.mayReceive)
					require.Equal(t, f2HolderVectorBool(t, v.Expected["transfer_locked"]), f.transferLocked)
					require.Equal(t, f2HolderVectorBool(t, v.Expected["receive_locked"]), f.receiveLocked)
					require.Equal(t, f2HolderVectorNumber(t, v.Expected["valid_from"]), f.validFrom)
					require.Equal(t, f2HolderVectorNumber(t, v.Expected["valid_until"]), f.validUntil)
				} else {
					require.Equal(t, f2HolderVectorBool(t, v.Expected["cleared"]), d.financialCrime.cleared)
					require.Equal(t, f2HolderVectorNumber(t, v.Expected["clearance_valid_until"]), d.financialCrime.clearanceValidUntil)
				}
			}
			// These caps/time are inert vector premises only, never admitted
			// network or CEB policy. Entry 181 forbids future-start writes,
			// unlike the draft's older start-only specimen.
			var mode string
			require.NoError(t, json.Unmarshal(ctx["mode"], &mode))
			if mode == "write" {
				e = d.validateWriteWindow(f2HolderVectorNumber(t, ctx["time"]), f2HolderVectorNumber(t, ctx["eligibility_cap"]), f2HolderVectorNumber(t, ctx["clearance_cap"]))
				switch refusal {
				case "eligibility-cap", "clearance-write-expiry", "clearance-cap":
					require.ErrorIs(t, e, ErrHolderDecisionAdmission)
				case "":
					if v.Name == "eligibility-start-based-candidate-future-start" {
						require.ErrorIs(t, e, ErrHolderDecisionAdmission)
					} else {
						require.NoError(t, e)
					}
				}
			}
		})
	}
}

func TestQualF2HolderFormatsNativeKeysEnvelopeDigest(t *testing.T) {
	base, vectors := f2HolderVectors(t)
	store := qualRegistrationStore(t, 0)
	native := sp238SCodec(t, store)
	codec, e := newHolderRecordCodec(native, 2048)
	require.NoError(t, e)
	root, journal := qualSP224State(t, store)
	root = bytes.Clone(root)
	unchanged := func() {
		t.Helper()
		after, at := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	token, holder := f2HolderVectorHex(t, base["token"]), f2HolderVectorHex(t, base["wallet"])
	for _, v := range vectors {
		raw, e := hex.DecodeString(v.Hex)
		require.NoError(t, e)
		var refusal string
		if x := v.Expected["refuse"]; x != nil {
			require.NoError(t, json.Unmarshal(x, &refusal))
		}
		ctx := f2HolderContext(base, v.Context)
		if v.Kind == "key" && refusal == "" {
			var kind, form string
			require.NoError(t, json.Unmarshal(ctx["record_kind"], &kind))
			require.NoError(t, json.Unmarshal(ctx["key_form"], &form))
			if kind == "profile" && form == "logical" {
				key, e := codec.profileKey(holder)
				require.NoError(t, e)
				require.Equal(t, raw, key)
			}
		}
		if v.Kind == "envelope" {
			var kind string
			require.NoError(t, json.Unmarshal(ctx["record_kind"], &kind))
			if kind != "eligibility" && kind != "financial_crime" {
				continue
			}
			class := HolderEligibilityDecision
			if kind == "financial_crime" {
				class = HolderFinancialCrimeDecision
			}
			d, e := codec.decisionEnvelope(class, token, holder, raw)
			switch refusal {
			case "":
				require.NoError(t, e, v.Name)
				require.Equal(t, f2HolderVectorNumber(t, v.Expected["version"]), d.version)
			case "predecessor-width", "hash-width", "storage-key", "body-version", "first-version-predecessor":
				require.ErrorIs(t, e, ErrHolderDecisionAdmission, v.Name)
				require.Equal(t, holderDecisionRecord{}, d, v.Name)
				unchanged()
			}
		}
		if v.Kind == "certificate_body" && refusal == "" {
			class := HolderEligibilityDecision
			var role string
			require.NoError(t, json.Unmarshal(v.Expected["role"], &role))
			if role == scopedFCA {
				class = HolderFinancialCrimeDecision
			}
			key, e := HolderDecisionKey(class, token, holder)
			require.NoError(t, e)
			body := f2HolderVectorHex(t, ctx["certified_body"])
			decision, e := codec.decision(class, body)
			require.NoError(t, e)
			prior := f2HolderVectorNumber(t, v.Expected["nonce"])
			prev := []byte(nil)
			if prior > 0 {
				prev = f2HolderVectorHex(t, ctx["prior_hash"])
			}
			view := HolderDecisionView{Class: class, Token: token, Holder: holder, Key: key, CEBEpoch: decision.identity.cebEpoch, Version: decision.version,
				CEBHash: f2HolderVectorHex(t, ctx["ceb_hash"]), DependencyHash: f2HolderVectorHex(t, ctx["dependency_hash"]), Predecessor: prev}
			digest, nonce, e := codec.writerDigest(view, body, prior)
			require.NoError(t, e, v.Name)
			require.Equal(t, f2HolderVectorHex(t, v.Expected["digest"]), digest)
			require.Equal(t, binary.BigEndian.AppendUint64(nil, prior), nonce)
			// Verify the complete approved certificate preimage via the existing
			// scoped-authority grammar, not a second format or signature.
			network := native.hasher.Compute("DRWA/NETWORK/v1" + string(f2HolderVectorHex(t, ctx["chain_id"])) + string(f2HolderVectorHex(t, ctx["genesis_hash"])))
			r, e := codec.writerRequest(view, body, prior, network, f2HolderVectorHex(t, ctx["scope"]), f2HolderVectorHex(t, ctx["owner"]), uint32(f2HolderVectorNumber(t, ctx["shard"])))
			require.NoError(t, e)
			set := scopedAuthoritySet{id: f2HolderVectorHex(t, ctx["set_id"]), hash: f2HolderVectorHex(t, ctx["set_hash"]),
				version: f2HolderVectorNumber(t, ctx["authority_version"]), predecessor: f2HolderVectorHex(t, ctx["set_predecessor_hash"]), predecessorVersion: f2HolderVectorNumber(t, ctx["set_predecessor_version"])}
			p := scopedAuthorityProof{requirement: scopedAuthorityRequirement{r.purpose, "writer", scopedCurrent}, notBefore: HeaderMilliseconds(f2HolderVectorNumber(t, v.Expected["not_before"])), until: HeaderMilliseconds(f2HolderVectorNumber(t, v.Expected["valid_until"]))}
			signed, e := scopedAuthorityCertificate(native, r, p, set)
			require.NoError(t, e)
			require.Equal(t, raw, signed, v.Name)

		}
	}
	// Structural bound, identity, native hasher and predecessor rejection:
	// none is a writer/authority proof.
	invalid, e := newHolderRecordCodec(nil, 2048)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, invalid)
	unchanged()
	invalid, e = newHolderRecordCodec(native, 0)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, invalid)
	unchanged()
	invalid, e = newHolderRecordCodec(native, native.maxBytes+1)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, invalid)
	unchanged()
	badHasher := *native
	badHasher.hasher = sha256.NewSha256()
	invalid, e = newHolderRecordCodec(&badHasher, 2048)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, invalid)
	unchanged()
	tiny, e := newHolderRecordCodec(native, 1)
	require.NoError(t, e)
	rejectedKey, e := tiny.profileKey(holder)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, rejectedKey)
	unchanged()
	rejectedKey, e = codec.profileKey(nil)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, rejectedKey)
	unchanged()
	d, e := codec.decision("unknown", nil)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Equal(t, holderDecisionRecord{}, d)
	unchanged()
	d, e = codec.decisionEnvelope("unknown", token, holder, nil)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Equal(t, holderDecisionRecord{}, d)
	unchanged()
	d, e = codec.decisionEnvelope(HolderEligibilityDecision, token, holder, nil)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Equal(t, holderDecisionRecord{}, d)
	unchanged()
	digest, nonce, e := codec.writerDigest(HolderDecisionView{}, nil, 0)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, digest)
	require.Nil(t, nonce)
	unchanged()
	key, e := HolderDecisionKey(HolderEligibilityDecision, token, holder)
	require.NoError(t, e)
	view := HolderDecisionView{Class: HolderEligibilityDecision, Token: token, Holder: holder, Key: key, CEBEpoch: 1, Version: 1,
		CEBHash: f2HolderVectorHex(t, base["ceb_hash"]), DependencyHash: f2HolderVectorHex(t, base["dependency_hash"])}
	digest, nonce, e = codec.writerDigest(view, nil, 0)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, digest)
	require.Nil(t, nonce)
	unchanged()
	digest, nonce, e = codec.writerDigest(view, nil, ^uint64(0))
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, digest)
	require.Nil(t, nonce)
	unchanged()
	request, e := codec.writerRequest(view, nil, 0, nil, nil, nil, 0)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Equal(t, scopedAuthorityRequest{}, request)
	unchanged()
	request, e = codec.writerRequest(view, nil, 0, bytes.Repeat([]byte{1}, 32), []byte("inert"), []byte("inert"), 0)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Equal(t, scopedAuthorityRequest{}, request)
	unchanged()
	require.ErrorIs(t, (holderDecisionRecord{}).validateWriteWindow(0, 0, 0), ErrHolderDecisionAdmission)
	unchanged()
	flag, e := holderBoolean([]byte{0, 1})
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.False(t, flag)
	unchanged()
	fields, e := codec.fields(bytes.Repeat([]byte{1}, native.maxBytes+1), 1)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.Nil(t, fields)
	unchanged()
}
