package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// P19: independently exercise the detached numeric boundary, without
// replacing the native parser or admitting any operation.
func TestQualPre10SP235DetachedAccountingRefusals(t *testing.T) {
	codec := qualRootLeafCodec(t)
	// Part A 2.5, L845-854: NFTv2 and DynamicNFT are unique instruments;
	// SFT and Meta (including dynamic variants) bear quantities. L2920
	// admits addition only where the family permits it. This oracle is
	// deliberately independent of the accounting classification predicate.
	for _, tc := range []struct {
		family      core.ESDTType
		addQuantity bool
	}{
		{core.NonFungibleV2, false},
		{core.DynamicNFT, false},
		{core.SemiFungible, true},
		{core.MetaFungible, true},
		{core.DynamicSFT, true},
		{core.DynamicMeta, true},
	} {
		family := tc.family
		t.Run(family.String(), func(t *testing.T) {
			prior := nonceSupply{big.NewInt(1), big.NewInt(1)}
			assertPrior := func() {
				require.Equal(t, big.NewInt(1), prior.issued)
				require.Equal(t, big.NewInt(1), prior.live)
			}
			burn := func(q int64, accepted bool) {
				quantity := big.NewInt(q)
				got, err := codec.nonceSupplyAfter(family, core.BuiltInFunctionESDTNFTBurn, &prior, quantity, nil)
				if accepted {
					require.NoError(t, err)
					require.Equal(t, big.NewInt(1), got.issued)
					require.Zero(t, got.live.Sign())
				} else {
					require.ErrorIs(t, err, errSupplyAccounting)
					require.Equal(t, nonceSupply{}, got)
				}
				require.Equal(t, big.NewInt(q), quantity)
				assertPrior()
			}
			burn(1, true)
			burn(2, false)
			burn(1, true)

			quantity := big.NewInt(1)
			got, err := codec.nonceSupplyAfter(family, core.BuiltInFunctionESDTNFTAddQuantity, &prior, quantity, nil)
			if tc.addQuantity {
				require.NoError(t, err)
				require.Equal(t, big.NewInt(2), got.issued)
				require.Equal(t, big.NewInt(2), got.live)
			} else {
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Equal(t, nonceSupply{}, got)
			}
			require.Equal(t, big.NewInt(1), quantity)
			assertPrior()
			burn(1, true)
			aggregate := &supplyAccounting{big.NewInt(2), big.NewInt(1), 0}
			advance := func(q int64, accepted bool) {
				quantity := big.NewInt(q)
				got, err := aggregate.advance(0, false, quantity, nil, codec.maxAmountBytes)
				if accepted {
					require.NoError(t, err)
					require.Equal(t, big.NewInt(2), got.cumulativeIssued)
					require.Zero(t, got.liveSupply.Sign())
					require.EqualValues(t, 1, got.nextSupplyNonce)
				} else {
					require.ErrorIs(t, err, errSupplyAccounting)
					require.Nil(t, got)
				}
				require.Equal(t, big.NewInt(q), quantity)
				require.Equal(t, big.NewInt(2), aggregate.cumulativeIssued)
				require.Equal(t, big.NewInt(1), aggregate.liveSupply)
				require.Zero(t, aggregate.nextSupplyNonce)
			}
			advance(1, true)
			advance(0, false)
			advance(2, false)
			advance(1, true)
		})
	}
}
