package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Compare ordinary account accounting in the existing experimental ample
// fixture with plain accounts. This exercises only positive ordinary transfers;
// it is not a measurement of a live network or of adopted programme limits.
func TestQualSP229Z7OrdinaryAmpleAccounting(t *testing.T) {
	w := sp229New(t, sp229Ample())
	plain := qualContainmentStore(t)
	t.Cleanup(func() { require.NoError(t, plain.Close()) })
	initialBudget := bytes.Clone(qualRegistryValue(t, w.store, sp229BudgetKey))
	initialExempt := bytes.Clone(qualRegistryValue(t, w.store, sp229ExemptKey))
	alice, bob := bytes.Repeat([]byte{0xa1}, 32), bytes.Repeat([]byte{0xb0}, 32)

	applyOrdinary := func(s state.AccountsAdapter) {
		a, err := s.LoadAccount(alice)
		require.NoError(t, err)
		b, err := s.LoadAccount(bob)
		require.NoError(t, err)
		sender, receiver := a.(state.UserAccountHandler), b.(state.UserAccountHandler)
		require.NoError(t, sender.AddToBalance(big.NewInt(1000)))
		for _, amount := range []int64{7, 13} {
			require.NoError(t, sender.SubFromBalance(big.NewInt(amount)))
			require.NoError(t, receiver.AddToBalance(big.NewInt(amount)))
			sender.IncreaseNonce(1)
			require.NoError(t, s.SaveAccount(sender))
			require.NoError(t, s.SaveAccount(receiver))
		}
		_, err = s.Commit()
		require.NoError(t, err)
		require.Zero(t, s.JournalLen())
	}
	type observation struct {
		balance    string
		nonce      uint64
		root, code []byte
	}
	readOrdinary := func(s state.AccountsAdapter) []observation {
		result := make([]observation, 0, 2)
		for _, address := range [][]byte{alice, bob} {
			a, err := s.GetExistingAccount(address)
			require.NoError(t, err)
			user := a.(state.UserAccountHandler)
			result = append(result, observation{user.GetBalance().String(), user.GetNonce(), bytes.Clone(user.GetRootHash()), bytes.Clone(user.GetCodeHash())})
		}
		require.Equal(t, "980", result[0].balance)
		require.Equal(t, uint64(2), result[0].nonce)
		require.Equal(t, "20", result[1].balance)
		require.Zero(t, result[1].nonce)
		return result
	}

	applyOrdinary(plain)
	applyOrdinary(w.store)
	expected := readOrdinary(plain)
	require.Equal(t, expected, readOrdinary(w.store))
	w.restart()
	require.Equal(t, expected, readOrdinary(w.store))
	require.Equal(t, initialBudget, qualRegistryValue(t, w.store, sp229BudgetKey))
	require.Equal(t, initialExempt, qualRegistryValue(t, w.store, sp229ExemptKey))
}
