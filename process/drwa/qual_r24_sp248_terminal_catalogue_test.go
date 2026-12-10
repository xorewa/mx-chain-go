package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Entry 244 and the independently admitted PB02-B HOLD: no OPEN redemption
// for any synthetic programme. These are labels for a design, not a native
// current-policy observation or a competent acceptance record.
func TestQualR24SP248SyntheticPB02Disposition(t *testing.T) {
	for _, row := range []struct {
		suffix  string
		closure string
		open    syntheticOpenRedemptionDisposition
	}{
		{"1", "burn-and-retire", syntheticOpenRedemptionNotAdmitted},
		{"2", "preserve-and-close", syntheticOpenRedemptionNotOffered},
		{"3", "burn-and-retire", syntheticOpenRedemptionNotOffered},
		{"4", "preserve-and-close", syntheticOpenRedemptionNotOffered},
		{"5", "burn-and-retire", syntheticOpenRedemptionNotOffered},
		{"6", "preserve-and-close", syntheticOpenRedemptionNotOffered},
	} {
		t.Run(row.suffix, func(t *testing.T) {
			programme := "synthetic-sp2-03-programme-" + row.suffix
			design, err := syntheticTerminalDesignFor(programme)
			require.NoError(t, err)
			require.Equal(t, programme, design.programme)
			require.Equal(t, row.closure, design.closure)
			require.Equal(t, row.open, design.openRedemption)
			require.Equal(t, row.closure == "burn-and-retire", design.burnException)
			require.Equal(t, row.closure == "preserve-and-close", design.trackPositions)
			for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.SemiFungible, core.MetaFungible, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta} {
				burn := core.BuiltInFunctionESDTNFTBurn
				if family == core.Fungible {
					burn = core.BuiltInFunctionESDTLocalBurn
				}
				require.Equal(t, syntheticSupplyDesignExcluded, syntheticTerminalSupplyDesign(programme, family, burn, "OPEN"))
				require.Equal(t, syntheticSupplyDesignHeld, syntheticOrdinarySupplyDesign(programme, supplyOrdinaryDecrease, family, burn, "OPEN"))
				want := syntheticSupplyDesignExcluded
				if row.closure == "burn-and-retire" {
					want = syntheticSupplyDesignHeld
				}
				require.Equal(t, want, syntheticTerminalSupplyDesign(programme, family, burn, "WIND_DOWN"))
			}
			require.Equal(t, syntheticSupplyDesignExcluded, syntheticTerminalSupplyDesign(programme, core.NonFungible, core.BuiltInFunctionESDTNFTBurn, "WIND_DOWN"))
		})
	}
	unknown, err := syntheticTerminalDesignFor("synthetic-sp2-03-programme-7")
	require.ErrorIs(t, err, errSyntheticTerminalDesign)
	require.Equal(t, syntheticTerminalDesign{}, unknown)
	require.Equal(t, syntheticOpenRedemptionUnknown, unknown.openRedemption)
}
