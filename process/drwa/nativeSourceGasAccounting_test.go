package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNativeSourceSpendFitsRemainder(t *testing.T) {
	// SYNTHETIC-FIXTURE: V9's native ESDTTransfer charge plus a provisional
	// Source+leg price. These are gas units, not an installed carrier tariff.
	const provided, retained, builtInBudget = uint64(401290), uint64(201290), uint64(200000)
	require.EqualValues(t, provided, retained+builtInBudget,
		"validated provision partitions into native spend and retained work")
	require.True(t, nativeSourceSpendFitsRemainder(provided, retained, builtInBudget),
		"native spend exactly equal to the unreserved budget is admitted")
	require.False(t, nativeSourceSpendFitsRemainder(provided, retained-1, builtInBudget),
		"one additional native gas unit cannot consume retained work")
	require.False(t, nativeSourceSpendFitsRemainder(provided, provided+1, builtInBudget),
		"an impossible VM remainder cannot underflow the spend calculation")
	require.False(t, nativeSourceSpendFitsRemainder(provided, retained+1, builtInBudget),
		"one unused native gas unit cannot become an unaccounted source surplus")
}
