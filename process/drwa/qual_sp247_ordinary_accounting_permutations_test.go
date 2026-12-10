package drwa

import (
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// All orders of four detached reporting observations. The expected totals are
// fixed independently of the reporting helper and its traversal.
func TestQualSP247OrdinaryAccountingPermutations(t *testing.T) {
	type item struct {
		label  string
		nonce  uint64
		amount int64
	}
	input := []item{{"EGLD", 0, 5}, {"sample-A", 1, 11}, {"sample-A", 2, 13}, {"sample-A", 1, 17}}
	totals := map[observedBatchAsset]int64{{"EGLD", 0}: 5, {"sample-A", 1}: 28, {"sample-A", 2}: 13}
	occurrences := map[observedBatchAsset]int{{"EGLD", 0}: 1, {"sample-A", 1}: 2, {"sample-A", 2}: 1}
	count := 0
	var visit func([]item, int)
	visit = func(items []item, index int) {
		if index != len(items) {
			for i := index; i < len(items); i++ {
				items[index], items[i] = items[i], items[index]
				visit(items, index+1)
				items[index], items[i] = items[i], items[index]
			}
			return
		}
		count++
		var legs []*vmcommon.ESDTTransfer
		for _, item := range items {
			legs = append(legs, &vmcommon.ESDTTransfer{ESDTTokenName: []byte(item.label),
				ESDTTokenNonce: item.nonce, ESDTValue: big.NewInt(item.amount)})
		}
		got, err := summarizeOrderedBatchAccounting(legs, orderedBatchAccountingBounds{4, 32, 16})
		require.NoError(t, err)
		require.Len(t, got, 3)
		var previous = -1
		seen := make(map[observedBatchAsset]bool)
		for _, total := range got {
			require.Contains(t, totals, total.asset)
			require.False(t, seen[total.asset])
			seen[total.asset] = true
			require.Equal(t, totals[total.asset], total.quantity.Int64())
			require.Equal(t, occurrences[total.asset], total.occurrences)
			require.Greater(t, total.firstLeg, previous)
			previous = total.firstLeg
			require.Less(t, total.firstLeg, len(items))
			require.Equal(t, total.asset, observedBatchAsset{items[total.firstLeg].label, items[total.firstLeg].nonce})
			for i := 0; i < total.firstLeg; i++ {
				require.NotEqual(t, total.asset, observedBatchAsset{items[i].label, items[i].nonce})
			}
			total.quantity.SetInt64(0)
		}
		for i, item := range items {
			require.Equal(t, item.amount, legs[i].ESDTValue.Int64())
		}
	}
	visit(input, 0)
	require.Equal(t, 24, count)
}
