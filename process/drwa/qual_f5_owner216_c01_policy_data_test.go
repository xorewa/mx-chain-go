package drwa

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Owner216 approves only the exact three inert fields. Check the actual
// native framing against the independently generated public vectors and the
// detached decoded interpretation. No full CEB, state, proof, appointment or
// route is constructed or exercised.
func TestQualF5Owner216ExactC01PolicyData(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_owner216_policy_fields.json")
	require.NoError(t, err)
	fixtureDigest := sha256.Sum256(raw)
	require.Equal(t, "bfb0add2d11157f649a832133a577851bdd7eb0e14903c575648b8c13aa8ae75", hex.EncodeToString(fixtureDigest[:]))
	var fixture struct {
		Source   string `json:"source_c01_sha256"`
		Sections []struct {
			Field  int    `json:"outer_field"`
			Name   string `json:"name"`
			Length int    `json:"length"`
			Hex    string `json:"hex"`
			Digest string `json:"sha256_artifact_integrity"`
		} `json:"sections"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.Equal(t, "26416714b00a11f4e41fc7e508d0a7cfa51671f5d1e8eabef7157cea5a7d48a8", fixture.Source)
	require.Len(t, fixture.Sections, 3)
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	actual := [][]byte{fields.transferMode, fields.capabilityMatrix, fields.eligibilityPolicy}
	for i, section := range fixture.Sections {
		require.Equal(t, []int{6, 7, 11}[i], section.Field)
		require.Equal(t, []int{12, 420, 112}[i], section.Length)
		expected, err := hex.DecodeString(section.Hex)
		require.NoError(t, err)
		require.Len(t, expected, section.Length)
		digest := sha256.Sum256(expected)
		require.Equal(t, section.Digest, hex.EncodeToString(digest[:]))
		require.Equal(t, expected, actual[i])
	}

	// This is only an in-process data view, not a retained or accepted CEB.
	body := &cebBody{tokenType: uint32(core.Fungible), closurePlan: []byte("preserve-and-close"),
		transferMode: actual[0], capabilityMatrix: actual[1], eligibilityPolicy: actual[2]}
	decoded, err := decodeC01PolicyData(codec, body)
	require.NoError(t, err)
	require.Equal(t, "gated-direct", decoded.transferMode)
	require.Equal(t, [2]c01ValueSelection{
		{"OPEN", "FungibleESDT", "DIRECT_TRANSFER", "SAME_ORIGIN_SHARD", "FIRST_EVIDENCED_UNSOLD_DISTRIBUTION"},
		{"SETUP", "FungibleESDT", "INITIAL_SUPPLY_INCREASE", "ORIGIN_ONLY", "ORIGIN_ONLY_INITIAL_ISSUANCE"},
	}, decoded.newValue)
	require.Equal(t, [4]c01D4Applicability{
		{"P1", "FIRST_DISTRIBUTION_SOURCE_RECIPIENT_EFFECT"},
		{"P3_PRE", "UNSOLD_ORIGIN_INVENTORY"},
		{"P3", "INITIAL_SUPPLY_EFFECT_CONTINUING_SUPPLY_STATE"},
		{"TERMINAL", "APPLICABLE_TERMINAL_INVENTORY_OR_CLAIM"},
	}, decoded.d4)
	require.False(t, decoded.sourceMustRemainEligible)
	require.EqualValues(t, 100, decoded.maxBeneficialUnits)
	require.EqualValues(t, 20, decoded.percentageNumerator)
	require.EqualValues(t, 100, decoded.percentageDenominator)
	require.EqualValues(t, 60000, decoded.resaleDelayMilliseconds)
	require.Equal(t, "EVIDENCED_UNSOLD_ORIGIN_ONLY", decoded.originAttribution)
}
