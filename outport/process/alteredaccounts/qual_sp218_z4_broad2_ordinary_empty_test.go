package alteredaccounts

import (
	"testing"

	"github.com/multiversx/mx-chain-go/outport/process/alteredaccounts/shared"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4Broad2OrdinaryEmptyOutport(t *testing.T) {
	provider, err := NewAlteredAccountsProvider(getMockArgs())
	require.NoError(t, err)
	// No pool is available on an idle outport tick. The public method
	// returns a non-nil empty collection, not a synthetic altered account.
	accounts, err := provider.ExtractAlteredAccountsFromPool(nil, shared.AlteredAccountsOptions{})
	require.NoError(t, err)
	require.NotNil(t, accounts)
	require.Empty(t, accounts)
}
