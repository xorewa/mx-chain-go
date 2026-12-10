package state_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// Reading the installed construction policy must not alter the account store.
func TestQualBaseRollbackFailureEnforcedReadback(t *testing.T) {
	adb := integrationtests.CreateInMemoryShardAccountsDB()
	address := bytes.Repeat([]byte{3}, 32)
	qualSP221Credit(t, adb, address, 10)
	root, err := adb.Commit()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := adb.JournalLen()

	check := func(expected bool) {
		t.Helper()
		require.Equal(t, expected, adb.RollbackFailureEnforced())
		require.NoError(t, adb.RollbackFailure())
		after, err := adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, adb.JournalLen())
	}
	check(false)
	adb.EnforceRollbackFailure()
	check(true)
	check(true)
}
