package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// D108 option B measurement, NOT an additional OPEN guard. The actual
// origin-native accounting and journal write one positive initial supply for
// each family and closure plan. The CEB/authorization/readiness providers in
// qualOwnedSupplyWriter are isolated accounting fixtures, not a product
// supply admission or authenticated all-shard proof at seal.
func TestQualF1InitialSupplyAccountingForBothClosurePlans(t *testing.T) {
	for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT,
		core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		for _, preserve := range []bool{true, false} {
			plan := "burn-and-retire"
			if preserve {
				plan = "preserve-and-close"
			}
			t.Run(family.String()+"/"+plan, func(t *testing.T) {
				w := qualOwnedSupplyNewPlan(t, family, preserve)
				w.begin(t)
				q := byte(5)
				if uniqueNonceFamily(family) {
					q = 1
				}
				mint := w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{q})
				if nonceFamily(family) {
					mint = w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, []byte{q},
						[]byte("name"), nil, nil, nil, []byte("uri"))
				}
				supplyKey, positionKey := qualSetupKeys()
				beforeSupply, beforePositions := w.read(t, supplyKey), w.read(t, positionKey)
				root, err := w.db.RootHash()
				require.NoError(t, err)
				journal := w.db.JournalLen()
				// The configured cap alone must not admit excess supply.
				require.ErrorIs(t, w.supply(t, mint, 0, big.NewInt(int64(q)-1)), errSupplyAccounting)
				after, err := w.db.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, w.db.JournalLen())
				require.Empty(t, w.owner.outputs)
				require.Equal(t, beforeSupply, w.read(t, supplyKey))
				require.Equal(t, beforePositions, w.read(t, positionKey))

				require.NoError(t, w.supply(t, mint, 0, big.NewInt(int64(q))))
				w.refresh(t)
				rec := w.recordsSupply(t)
				require.Equal(t, big.NewInt(int64(q)), rec.accounting.liveSupply)
				require.Equal(t, big.NewInt(int64(q)), rec.accounting.cumulativeIssued)
				require.Equal(t, uint64(1), rec.accounting.nextSupplyNonce)
				if preserve {
					w.positions(t, 1, uint64(q))
					t.Logf("MEASURED %s: origin tracked quantity and live supply both %d", plan, q)
				} else {
					require.Empty(t, w.read(t, positionKey), "burn-and-retire intentionally has no position state")
					t.Logf("MEASURED %s: live supply %d; no position state by design", plan, q)
				}
				require.NoError(t, w.owner.Abort())
				require.True(t, bytes.Equal(beforeSupply, w.read(t, supplyKey)))
				require.True(t, bytes.Equal(beforePositions, w.read(t, positionKey)))
			})
		}
	}
}
