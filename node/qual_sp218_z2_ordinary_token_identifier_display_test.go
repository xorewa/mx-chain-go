package node

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Only the local ordinary token identifier's display suffix is formatted;
// no issuance, account query, lookup, nonce update, or state is involved.
func TestQualSP218Z2OrdinaryTokenIdentifierDisplay(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		nonce uint64
		want  string
	}{
		{"first", 1, "ITEM-abcdef-01"},
		{"one_byte", 255, "ITEM-abcdef-ff"},
		{"two_bytes", 256, "ITEM-abcdef-0100"},
		{"wide", 0x0102030405060708, "ITEM-abcdef-0102030405060708"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, adjustNftTokenIdentifier("ITEM-abcdef", tc.nonce))
		})
	}
}

// Dynamic display labels are included in their ordinary public type families,
// as distinct from checking merely identical strings.
func TestQualSP218Z2OrdinaryTokenReportFamilyLabels(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		label, family string
	}{
		{core.DynamicNFTESDT, core.NonFungibleESDT},
		{core.DynamicNFTESDT, core.NonFungibleESDTv2},
		{core.NonFungibleESDT, core.NonFungibleESDTv2},
		{core.NonFungibleESDTv2, core.NonFungibleESDT},
		{core.DynamicSFTESDT, core.SemiFungibleESDT},
	} {
		require.True(t, tokenTypeEquals([]byte(tc.label), tc.family))
	}
}
