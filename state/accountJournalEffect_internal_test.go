package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A synthetic ordinary presentation must not be published in the absence
// of a native journal step, even if its supplier reports success.
func TestAccountJournalEffectIndexRequiresNativeEntry(t *testing.T) {
	adb := &AccountsDB{}
	var applied, reverted, invalidated int
	effect := AccountJournalEffect{
		Apply:      func() { applied++ },
		Revert:     func() { reverted++ },
		Invalidate: func() { invalidated++ },
	}
	adb.mutOp.Lock()
	err := adb.bindAccountJournalEffect(0, effect)
	adb.mutOp.Unlock()
	require.ErrorIs(t, err, errInvalidAccountJournalEffect)
	require.Empty(t, adb.journalEffects)
	require.Equal(t, 0, applied)
	require.Equal(t, 0, reverted)
	require.Equal(t, 1, invalidated)
}
