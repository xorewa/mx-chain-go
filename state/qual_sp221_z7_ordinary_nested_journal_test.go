package state_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// Exercise ordinary account balances and nonces with an actual in-memory
// journal. A second independent store applies only the accepted updates;
// its committed root is the expected ordinary result.
func TestQualSP221Z7OrdinaryNestedJournalRollback(t *testing.T) {
	first := bytes.Repeat([]byte{11}, 32)
	second := bytes.Repeat([]byte{22}, 32)

	makeStore := func(t *testing.T) *state.AccountsDB {
		t.Helper()
		db := integrationtests.CreateInMemoryShardAccountsDB()
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		for _, initial := range []struct {
			address []byte
			balance int64
		}{{first, 100}, {second, 20}} {
			account, err := db.LoadAccount(initial.address)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			require.NoError(t, user.AddToBalance(big.NewInt(initial.balance)))
			require.NoError(t, db.SaveAccount(user))
		}
		return db
	}

	transfer := func(t *testing.T, db *state.AccountsDB, from, to []byte, amount int64) {
		t.Helper()
		account, err := db.LoadAccount(from)
		require.NoError(t, err)
		sender := account.(state.UserAccountHandler)
		require.NoError(t, sender.SubFromBalance(big.NewInt(amount)))
		sender.IncreaseNonce(1)
		require.NoError(t, db.SaveAccount(sender))

		account, err = db.LoadAccount(to)
		require.NoError(t, err)
		receiver := account.(state.UserAccountHandler)
		require.NoError(t, receiver.AddToBalance(big.NewInt(amount)))
		require.NoError(t, db.SaveAccount(receiver))
	}

	assertAccount := func(t *testing.T, db *state.AccountsDB, address []byte, amount int64, nonce uint64) {
		t.Helper()
		account, err := db.LoadAccount(address)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		require.Equal(t, big.NewInt(amount), user.GetBalance())
		require.Equal(t, nonce, user.GetNonce())
	}

	subject, reference := makeStore(t), makeStore(t)
	base, err := subject.Commit()
	require.NoError(t, err)
	expectedBase, err := reference.Commit()
	require.NoError(t, err)
	require.Equal(t, expectedBase, base)
	require.Zero(t, subject.JournalLen())

	transfer(t, subject, first, second, 10)
	checkpoint := subject.JournalLen()
	require.Positive(t, checkpoint)
	checkpointRoot, err := subject.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, base, checkpointRoot)
	assertAccount(t, subject, first, 90, 1)
	assertAccount(t, subject, second, 30, 0)

	transfer(t, subject, first, second, 5)
	require.Greater(t, subject.JournalLen(), checkpoint)
	assertAccount(t, subject, first, 85, 2)
	assertAccount(t, subject, second, 35, 0)

	require.NoError(t, subject.RevertToSnapshot(checkpoint))
	require.Equal(t, checkpoint, subject.JournalLen())
	assertAccount(t, subject, first, 90, 1)
	assertAccount(t, subject, second, 30, 0)
	restored, err := subject.RootHash()
	require.NoError(t, err)
	require.Equal(t, checkpointRoot, restored)

	transfer(t, reference, first, second, 10)
	expected, err := reference.Commit()
	require.NoError(t, err)
	actual, err := subject.Commit()
	require.NoError(t, err)
	require.Equal(t, expected, actual)
	require.Equal(t, restored, actual)
	require.Zero(t, subject.JournalLen())

	transfer(t, subject, second, first, 7)
	transfer(t, reference, second, first, 7)
	assertAccount(t, subject, first, 97, 1)
	assertAccount(t, subject, second, 23, 1)
	expectedFinal, err := reference.Commit()
	require.NoError(t, err)
	actualFinal, err := subject.Commit()
	require.NoError(t, err)
	require.Equal(t, expectedFinal, actualFinal)
	require.NotEqual(t, actual, actualFinal)
	require.Zero(t, subject.JournalLen())
	t.Logf("ordinary synthetic roots: base=%x checkpoint=%x final=%x", base, actual, actualFinal)
}
