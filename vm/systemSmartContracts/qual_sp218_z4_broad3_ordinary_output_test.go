package systemSmartContracts

import (
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Read an already constructed synthetic output record; no contract runs,
// sends, balance mutations or persistent storage operations.
func TestQualSP218Z4Broad3OrdinaryOutputAmountReadback(t *testing.T) {
	record := []byte("ordinary output account")
	host := &vmContext{outputAccounts: map[string]*vmcommon.OutputAccount{
		string(record): {Address: record, BalanceDelta: big.NewInt(12)},
	}}
	require.Equal(t, big.NewInt(12), host.GetTotalSentToUser(record))
	require.Equal(t, big.NewInt(0), host.GetTotalSentToUser([]byte("no output")))
}
