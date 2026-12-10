package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualR24SP248PPRefusals(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	for _, failAt := range []int{1, 2} {
		t.Run([]string{"PP06", "PP07"}[failAt-1], func(t *testing.T) {
			bad := *codec
			calls := 0
			bad.marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(v interface{}) ([]byte, error) {
				calls++
				if calls == failAt {
					return nil, errors.New("synthetic row encoding failure")
				}
				return codec.marshaller.Marshal(v)
			}}
			raw, ref, err := encodeSyntheticSupplyProfile(&bad, "synthetic-sp2-03-programme-1", 1)
			require.Error(t, err)
			require.Nil(t, raw)
			require.Equal(t, LocalDependencyReference{}, ref)
			require.Equal(t, failAt, calls, "failed row must stop the profile construction")
		})
	}
	p := "synthetic-sp2-03-programme-2"
	base := syntheticSupplyDirectionFacts{factors: supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1,
		tokenRestrictionClear: true, receiptLocusKnown: true, mayReceive: true, receiveUnlocked: true, supplyReceiptClear: true, holderReceiveClear: true, destructionClear: true, claimDetermined: true}
	require.ErrorIs(t, assessSyntheticSupplyDirection(p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP_SEALED", base), errSupplyAccounting, "PP24")
	f := base
	f.tokenRestrictionClear = false
	require.ErrorIs(t, assessSyntheticSupplyDirection(p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP", f), errSupplyAccounting, "PP25")
	f = base
	f.firstP09 = true
	require.ErrorIs(t, assessSyntheticSupplyDirection(p, supplyOrdinaryIncrease, core.NonFungibleV2, core.BuiltInFunctionESDTNFTCreate, "SETUP", f), errSupplyAccounting, "PP29")
	require.ErrorIs(t, assessSyntheticSupplyDirection(p, supplyOrdinaryDecrease, core.Fungible, core.BuiltInFunctionESDTLocalBurn, "OPEN", f), errSupplyAccounting, "PP30")
	f = base
	f.mayReceive = false
	require.ErrorIs(t, assessSyntheticSupplyDirection(p, supplyOrdinaryIncrease, core.Fungible, core.BuiltInFunctionESDTLocalMint, "SETUP", f), errSupplyAccounting, "PP33")
}
