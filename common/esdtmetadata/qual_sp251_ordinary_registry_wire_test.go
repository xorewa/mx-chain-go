package esdtmetadata_test

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/stretchr/testify/require"
)

// Synthetic ordinary registry report records only. Role strings are inert
// display labels; the fixture neither grants roles nor represents authority.
func TestQualSP251OrdinaryRegistryWireReadback(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.DynamicNFTESDT,
		core.SemiFungibleESDT, core.MetaESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			roles := []*systemSmartContracts.ESDTRoles{
				{Address: []byte("report-address-b"), Roles: [][]byte{[]byte("report-label-2"), []byte("report-label-1")}},
				{Address: []byte("report-address-a"), Roles: [][]byte{[]byte("report-label-3")}},
			}
			v1 := &systemSmartContracts.ESDTDataV1{
				OwnerAddress: []byte("report-owner"), TokenName: []byte("Example"),
				TickerName: []byte("EXAMPLE"), TokenType: []byte(family),
				MintedValue: big.NewInt(123456), BurntValue: big.NewInt(789),
				SpecialRoles: roles,
			}
			v2 := &systemSmartContracts.ESDTDataV2{
				OwnerAddress: v1.OwnerAddress, TokenName: v1.TokenName,
				TickerName: v1.TickerName, TokenType: v1.TokenType,
				MintedValue: v1.MintedValue, BurntValue: v1.BurntValue,
				SpecialRoles: roles,
			}
			first, err := v1.Marshal()
			require.NoError(t, err)
			second, err := v2.Marshal()
			require.NoError(t, err)
			require.Equal(t, first, second)

			var fromV1 systemSmartContracts.ESDTDataV2
			var fromV2 systemSmartContracts.ESDTDataV1
			require.NoError(t, fromV1.Unmarshal(first))
			require.NoError(t, fromV2.Unmarshal(second))
			require.Equal(t, v2, &fromV1)
			require.Equal(t, v1, &fromV2)
			fromV1.SpecialRoles[0].Roles[0][0] = 'X'
			fromV1.TokenName[0] = 'X'
			require.Equal(t, v1, &fromV2)
			unchanged, err := fromV2.Marshal()
			require.NoError(t, err)
			require.Equal(t, second, unchanged)
			t.Logf("ordinary-registry-wire %s %x", family, sha256.Sum256(unchanged))
		})
	}
}
