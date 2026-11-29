package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// The output holder must preserve already accumulated value when code is
// updated a second time. This uses stock VM context data only.
func TestQualSP218OrdinaryVMContextCodeUpdate(t *testing.T) {
	ctx, err := NewVMContext(createDefaultEeiArgs())
	require.NoError(t, err)
	address := []byte("ordinary-output")
	ctx.AddCode(address, []byte("old code"))
	ctx.AddTxValueToSmartContract(big.NewInt(12), address)
	ctx.AddCode(address, []byte("new code"))
	require.Equal(t, []byte("new code"), ctx.outputAccounts[string(address)].Code)
	require.Equal(t, big.NewInt(12), ctx.GetBalance(address))
}
