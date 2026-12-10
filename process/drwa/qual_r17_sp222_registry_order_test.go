package drwa

import (
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualR17SP222RegistryWaitsForEarlierNativeMember(t *testing.T) {
	const first, second = "TOKEN-abcdef", "OTHER-abcdef"
	price := sp238ERegistryDeltaPriced
	meta := sp238ERegistryWith(t, price)
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(first, sp279Total(price, 3))))
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(second, sp279Total(price, 3))))
	_, outputs, err := meta.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 2)
	for _, existing := range []bool{false, true} {
		name := "fresh"
		if existing {
			name = "existing"
		}
		t.Run(name, func(t *testing.T) {
			w := newRegistrySettlementWorld(t, existing)
			root := w.root()
			// The second legitimate registration reached this shard first.
			b, in := w.delivery(second, sp279Deltas(t, outputs[1])[0], false, 1)
			w.beginRegistry(b)
			out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			require.ErrorIs(t, err, ErrInvalidRegistryDelta)
			require.Nil(t, out)
			w.revert()
			require.Equal(t, root, w.root())
			w.status(second, false, false)
			a, in := w.delivery(first, sp279Deltas(t, outputs[0])[0], false)
			w.beginRegistry(a)
			out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			require.NoError(t, err)
			require.Empty(t, out.ReturnData)
			w.commitRegistry(a)
			b, in = w.delivery(second, sp279Deltas(t, outputs[1])[0], false, 1)
			w.beginRegistry(b)
			out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
			require.NoError(t, err)
			require.Empty(t, out.ReturnData)
			w.commitRegistry(b)
			w.restart()
			w.status(first, true, false)
			w.status(second, true, false)
		})
	}
}

// Two valid metachain deliveries can share one executing shard block.
// Each recorded member is selected by its own exact native miniblock.
func TestQualR17SP222RegistryTwoNativeDeliveriesInOneBlock(t *testing.T) {
	const first, second = "TOKEN-abcdef", "OTHER-abcdef"
	price := sp238ERegistryDeltaPriced
	meta := sp238ERegistryWith(t, price)
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(first, sp279Total(price, 3))))
	require.NoError(t, meta.registration.RegisterToken(sp279Creator(second, sp279Total(price, 3))))
	_, outputs, err := meta.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 2)
	w := newRegistrySettlementWorld(t, true)
	firstHeader, firstInput := w.delivery(first, sp279Deltas(t, outputs[0])[0], false)
	secondHeader, secondInput := w.delivery(second, sp279Deltas(t, outputs[1])[0], false, 1)
	a, b := firstHeader.(*block.HeaderV3), secondHeader.(*block.HeaderV3)
	// Omission of the first metachain ref supplies no authoritative origin
	// for the first delivery. Restore the complete native selection instead.
	root := w.root()
	b.MiniBlockHeaders = append(a.MiniBlockHeaders, b.MiniBlockHeaders...)
	w.beginRegistry(b)
	refused, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, firstInput)
	require.Error(t, err)
	require.Nil(t, refused)
	w.revert()
	require.Equal(t, root, w.root())
	w.status(first, false, false)
	b.MetaBlockHashes = append(a.MetaBlockHashes, b.MetaBlockHashes...)
	w.beginRegistry(b)
	for _, in := range []*vmcommon.ContractCallInput{firstInput, secondInput} {
		out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
		require.NoError(t, err)
		require.Empty(t, out.ReturnData)
	}
	w.commitRegistry(b)
	w.restart()
	w.status(first, true, false)
	w.status(second, true, false)
}
