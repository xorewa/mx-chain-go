package accounts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Equality of independent ordinary display records, not accounts or state.
func TestQualSP218Z2OrdinaryUserViewDistinction(t *testing.T) {
	base := func() UserAccountData {
		return UserAccountData{Nonce: 8, Balance: big.NewInt(300), DeveloperReward: big.NewInt(9), UserName: []byte("view")}
	}
	for _, tc := range []struct {
		name string
		edit func(*UserAccountData)
	}{
		{"nonce view", func(v *UserAccountData) { v.Nonce = 9 }},
		{"balance view", func(v *UserAccountData) { v.Balance = big.NewInt(301) }},
		{"reward view", func(v *UserAccountData) { v.DeveloperReward = big.NewInt(10) }},
		{"label", func(v *UserAccountData) { v.UserName = []byte("other") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := base(), base()
			tc.edit(&b)
			require.False(t, a.Equal(&b))
		})
	}
	var absent *UserAccountData
	present := base()
	require.True(t, absent.Equal(nil))
	require.True(t, absent.Equal((*UserAccountData)(nil)))
	require.False(t, present.Equal(absent))
	require.False(t, absent.Equal(&present))
}
