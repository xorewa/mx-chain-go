package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The withdrawn native-asset route must remain closed for both a nil and a
// non-nil receiver. None of these calls writes a root or funds a carrier.
func TestX58R52WithdrawnRootFundingOwnerRefuses(t *testing.T) {
	var absent *RootStartFundingOwner
	require.True(t, absent.IsInterfaceNil())
	require.False(t, new(RootStartFundingOwner).IsInterfaceNil())
	for _, owner := range []*RootStartFundingOwner{absent, new(RootStartFundingOwner)} {
		_, err := owner.Read(RootSelectedRecord{})
		require.ErrorIs(t, err, ErrCarrierFunding)
		require.ErrorIs(t, owner.Release(RootSelectedRecord{}), ErrCarrierFunding)
		output, gas, err := owner.Drive(nil, 1)
		require.Nil(t, output)
		require.Zero(t, gas)
		require.ErrorIs(t, err, ErrCarrierFunding)
	}
}
