package alteredaccounts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	"github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z2OrdinaryAlteredAccountBalanceDisplay(t *testing.T) {
	provider, err := NewAlteredAccountsProvider(getMockArgs())
	require.NoError(t, err)
	require.False(t, provider.IsInterfaceNil())

	large, ok := new(big.Int).SetString("18446744073709551617", 10)
	require.True(t, ok)
	for _, tc := range []struct {
		balance *big.Int
		text    string
		nonce   uint64
	}{
		{big.NewInt(0), "0", 0},
		{large, "18446744073709551617", 42},
	} {
		account := &state.UserAccountStub{Balance: tc.balance, Nonce: tc.nonce}
		got := provider.getAlteredAccountFromUserAccounts("report-label", account)
		require.Equal(t, &alteredAccount.AlteredAccount{
			Address: "report-label", Balance: tc.text, Nonce: tc.nonce,
		}, got)
	}
}
