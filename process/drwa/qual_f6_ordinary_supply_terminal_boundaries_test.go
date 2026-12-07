package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Detached integer examples only. The two-byte limit and cap are fixture
// values, not a selected resource profile, authority, supply state or operation.
func TestQualF6OrdinarySupplyExactCapAndWidth(t *testing.T) {
	cap := big.NewInt(65_535)
	state := newSupplyAccounting()
	for i, example := range []struct {
		increase bool
		quantity int64
		issued   int64
		live     int64
	}{
		{true, 65_534, 65_534, 65_534},
		{true, 1, 65_535, 65_535},
		{false, 255, 65_535, 65_280},
		{false, 65_280, 65_535, 0},
	} {
		quantity := big.NewInt(example.quantity)
		priorIssued := new(big.Int).Set(state.cumulativeIssued)
		priorLive := new(big.Int).Set(state.liveSupply)
		priorNonce := state.nextSupplyNonce
		next, err := state.advance(uint64(i), example.increase, quantity, cap, 2)
		require.NoError(t, err)
		require.Zero(t, next.cumulativeIssued.Cmp(big.NewInt(example.issued)))
		require.Zero(t, next.liveSupply.Cmp(big.NewInt(example.live)))
		require.Equal(t, uint64(i+1), next.nextSupplyNonce)
		require.Zero(t, state.cumulativeIssued.Cmp(priorIssued))
		require.Zero(t, state.liveSupply.Cmp(priorLive))
		require.Equal(t, priorNonce, state.nextSupplyNonce)
		require.Equal(t, big.NewInt(example.quantity), quantity)
		require.Equal(t, big.NewInt(65_535), cap)

		// A successor's detached integer fields must not alias either input.
		// Mutate the returned integer fields in this offline fixture,
		// then verify the original predecessor and inputs remain available.
		next.cumulativeIssued.SetInt64(0)
		require.Zero(t, next.liveSupply.Cmp(big.NewInt(example.live)))
		next.liveSupply.SetInt64(0)
		require.Zero(t, state.cumulativeIssued.Cmp(priorIssued))
		require.Zero(t, state.liveSupply.Cmp(priorLive))
		require.Equal(t, big.NewInt(example.quantity), quantity)
		require.Equal(t, big.NewInt(65_535), cap)
		next.cumulativeIssued.SetInt64(example.issued)
		next.liveSupply.SetInt64(example.live)
		state = next
	}
}

// Positive finite-cap nonce arithmetic over the existing quantity families.
// The arithmetic and structural codec never invoke a native value operation.
func TestQualF6OrdinaryNonceExactCapAndDetachedTerminal(t *testing.T) {
	capBytes := bytes.Repeat([]byte{0xff}, 32)
	for _, family := range []struct {
		name  string
		value core.ESDTType
	}{
		{"SFT", core.SemiFungible},
		{"Meta", core.MetaFungible},
		{"DynamicSFT", core.DynamicSFT},
		{"DynamicMeta", core.DynamicMeta},
	} {
		t.Run(family.name, func(t *testing.T) {
			r := qualRootLeafCodec(t)
			cap := new(big.Int).SetBytes(capBytes)
			startBytes := bytes.Clone(capBytes)
			startBytes[len(startBytes)-1] = 0xfe
			quantity := new(big.Int).SetBytes(startBytes)
			created, err := r.nonceSupplyAfter(family.value, core.BuiltInFunctionESDTNFTCreate, nil, quantity, cap)
			require.NoError(t, err)
			require.Equal(t, startBytes, created.issued.Bytes())
			require.Equal(t, startBytes, created.live.Bytes())

			addOne := big.NewInt(1)
			full, err := r.nonceSupplyAfter(family.value, core.BuiltInFunctionESDTNFTAddQuantity, &created, addOne, cap)
			require.NoError(t, err)
			require.Equal(t, capBytes, full.issued.Bytes())
			require.Equal(t, capBytes, full.live.Bytes())
			require.Equal(t, startBytes, created.issued.Bytes())
			require.Equal(t, startBytes, created.live.Bytes())
			require.Equal(t, startBytes, quantity.Bytes())
			require.Equal(t, big.NewInt(1), addOne)

			// A complete lawful numeric decrease preserves cumulative issue.
			// No decrease-class, authority, custody or physical effect is inferred.
			decrease := new(big.Int).Set(cap)
			terminal, err := r.nonceSupplyAfter(family.value, core.BuiltInFunctionESDTNFTBurn, &full, decrease, cap)
			require.NoError(t, err)
			require.Equal(t, capBytes, terminal.issued.Bytes())
			require.Zero(t, terminal.live.Sign())
			require.Equal(t, capBytes, full.live.Bytes())
			require.Equal(t, capBytes, decrease.Bytes())

			raw, err := r.nonceValue(family.value, terminal)
			require.NoError(t, err)
			decoded, err := r.decodeNonceValue(family.value, raw)
			require.NoError(t, err)
			require.Equal(t, capBytes, decoded.issued.Bytes())
			require.Zero(t, decoded.live.Sign())

			terminal.issued.SetInt64(1)
			terminal.live.SetInt64(1)
			require.Equal(t, capBytes, full.issued.Bytes())
			require.Equal(t, capBytes, full.live.Bytes())
			require.Equal(t, capBytes, cap.Bytes())
			require.Equal(t, capBytes, decrease.Bytes())
			require.Equal(t, capBytes, decoded.issued.Bytes())
			require.Zero(t, decoded.live.Sign())
		})
	}
}

// Ordinary numeric carrier arithmetic only: compare each legitimate
// positive residual with the independent sum of unused work, the larger
// outcome allowance and completion. These are not admitted tariffs.
func TestQualF6OrdinaryTerminalBudgetResidual(t *testing.T) {
	for _, example := range []struct {
		name       string
		price      CarrierPrice
		reserved   uint64
		actualWork uint64
		remaining  uint64
	}{
		{"success larger", CarrierPrice{Destination: 20, Success: 9, Refund: 5, Completion: 3}, 32, 7, 25},
		{"refund larger", CarrierPrice{Destination: 20, Success: 5, Refund: 9, Completion: 3}, 32, 7, 25},
		{"both equal", CarrierPrice{Destination: 20, Success: 9, Refund: 9, Completion: 3}, 32, 20, 12},
	} {
		t.Run(example.name, func(t *testing.T) {
			reserved, err := carrierLegGas(example.price)
			require.NoError(t, err)
			require.Equal(t, example.reserved, reserved)
			remaining, err := valueDestinationGas(example.price, reserved, example.actualWork)
			require.NoError(t, err)
			require.Equal(t, example.remaining, remaining)
			require.Equal(t, reserved, example.actualWork+remaining)
		})
	}
}
