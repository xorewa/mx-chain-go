package state_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// A local ordinary username fixture exercises positive read-only account
// journal views. No transaction, rollback, protocol record or external store.
func TestQualSP221Z5OrdinaryJournalReadView(t *testing.T) {
	db := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	addr := bytes.Repeat([]byte{0x42}, 32)
	seed := func(name string) {
		t.Helper()
		a, err := db.LoadAccount(addr)
		require.NoError(t, err)
		u := a.(state.UserAccountHandler)
		u.SetUserName([]byte(name))
		require.NoError(t, db.SaveAccount(u))
	}
	assertView := func(name string, journal int, root []byte) {
		t.Helper()
		for i := 0; i < 3; i++ {
			a, err := db.GetExistingAccount(addr)
			require.NoError(t, err)
			u := a.(state.UserAccountHandler)
			require.Equal(t, []byte(name), u.GetUserName())
			require.Zero(t, u.GetNonce())
			require.Equal(t, journal, db.JournalLen())
			actualRoot, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, actualRoot)
		}
	}

	seed("morning-report")
	base, err := db.Commit()
	require.NoError(t, err)
	require.Zero(t, db.JournalLen())
	assertView("morning-report", 0, base)

	seed("evening-report")
	checkpoint := db.JournalLen()
	require.Positive(t, checkpoint)
	pending, err := db.RootHash()
	require.NoError(t, err)
	assertView("evening-report", checkpoint, pending)

	final, err := db.Commit()
	require.NoError(t, err)
	require.Zero(t, db.JournalLen())
	assertView("evening-report", 0, final)
	t.Logf("synthetic ordinary read views: %x %x", base, final)
}
