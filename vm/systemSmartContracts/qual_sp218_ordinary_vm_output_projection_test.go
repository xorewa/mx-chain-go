package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218OrdinaryVMOutputProjection(t *testing.T) {
	args := createDefaultEeiArgs()
	args.BlockChainHook = &mock.BlockChainHookStub{CurrentNonceCalled: func() uint64 { return 12 }}
	host, err := NewVMContext(args)
	require.NoError(t, err)

	addr := []byte("ordinary-output")
	code := []byte{1, 2, 3}
	metadata := []byte{4, 5}
	deployer := []byte("ordinary-deployer")
	host.outputAccounts[string(addr)] = &vmcommon.OutputAccount{
		Address: addr, Code: code, Nonce: 7, CodeMetadata: metadata,
		CodeDeployerAddress: deployer, BalanceDelta: big.NewInt(14),
	}
	host.output = [][]byte{[]byte("first"), []byte("second")}
	host.gasRemaining = 21
	host.returnMessage = "ordinary-output-message"
	got := host.CreateVMOutput()
	require.Len(t, got.OutputAccounts, 1)
	account := got.OutputAccounts[string(addr)]
	require.Equal(t, addr, account.Address)
	require.Equal(t, code, account.Code)
	require.Equal(t, uint64(7), account.Nonce)
	require.Equal(t, metadata, account.CodeMetadata)
	require.Equal(t, deployer, account.CodeDeployerAddress)
	require.Equal(t, big.NewInt(14), account.BalanceDelta)
	require.Equal(t, [][]byte{[]byte("first"), []byte("second")}, got.ReturnData)
	require.Equal(t, uint64(21), got.GasRemaining)
	require.Equal(t, big.NewInt(0), got.GasRefund)
	require.Equal(t, "ordinary-output-message", got.ReturnMessage)
}
