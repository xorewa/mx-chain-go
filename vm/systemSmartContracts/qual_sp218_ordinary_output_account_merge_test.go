package systemSmartContracts

import (
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exercise detached ordinary VM output representation, not an installed account
// or an executing operation.
func TestQualSP218OrdinaryOutputAccountMerge(t *testing.T) {
	left := &vmcommon.OutputAccount{Nonce: 2, GasUsed: 3, BytesAddedToStorage: 4, BytesDeletedFromStorage: 5}
	right := &vmcommon.OutputAccount{
		Address: []byte("output account"), Balance: big.NewInt(20), BalanceDelta: big.NewInt(7),
		Code: []byte("display code"), CodeMetadata: []byte{1, 2}, CodeDeployerAddress: []byte("deployer"),
		Nonce: 6, GasUsed: 8, BytesAddedToStorage: 9, BytesDeletedFromStorage: 10,
		OutputTransfers: []vmcommon.OutputTransfer{{Index: 1}},
	}
	addOutputAccounts(left, right)
	require.Equal(t, &vmcommon.OutputAccount{
		Address: right.Address, Balance: big.NewInt(20), BalanceDelta: big.NewInt(7),
		Code: right.Code, CodeMetadata: right.CodeMetadata, CodeDeployerAddress: right.CodeDeployerAddress,
		Nonce: 6, GasUsed: 11, BytesAddedToStorage: 13, BytesDeletedFromStorage: 15,
		OutputTransfers: []vmcommon.OutputTransfer{{Index: 1}},
	}, left)

	addOutputAccounts(left, &vmcommon.OutputAccount{Nonce: 1, BalanceDelta: big.NewInt(2), GasUsed: 2,
		OutputTransfers: []vmcommon.OutputTransfer{{Index: 2}}})
	require.Equal(t, uint64(6), left.Nonce)
	require.Equal(t, big.NewInt(9), left.BalanceDelta)
	require.Equal(t, uint64(13), left.GasUsed)
	require.Equal(t, []vmcommon.OutputTransfer{{Index: 1}, {Index: 2}}, left.OutputTransfers)
	require.Equal(t, right.Address, left.Address)
	require.Equal(t, right.Code, left.Code)
	require.Equal(t, right.CodeMetadata, left.CodeMetadata)
	require.Equal(t, right.CodeDeployerAddress, left.CodeDeployerAddress)
}
