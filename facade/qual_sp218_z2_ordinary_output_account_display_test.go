package facade

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/facade/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached ordinary output presentation only. Every field is synthetic display
// data: no query, storage write, real account, VM invocation, or transfer runs.
func TestQualSP218Z2OrdinaryOutputAccountDisplay(t *testing.T) {
	nf := &nodeFacade{node: &mock.NodeStub{}}
	input := &vmcommon.VMOutput{
		ReturnCode:    vmcommon.Ok,
		ReturnData:    [][]byte{[]byte("summary")},
		ReturnMessage: "display",
		GasRemaining:  11,
		GasRefund:     big.NewInt(2),
		OutputAccounts: map[string]*vmcommon.OutputAccount{
			"one": {
				Address:      []byte("one"),
				Nonce:        7,
				Balance:      big.NewInt(19),
				BalanceDelta: big.NewInt(3),
				StorageUpdates: map[string]*vmcommon.StorageUpdate{
					"label": {Offset: []byte("label"), Data: []byte("text")},
				},
				OutputTransfers: []vmcommon.OutputTransfer{
					{SenderAddress: []byte("one"), Value: big.NewInt(4), GasLimit: 8, Data: []byte("first")},
					{SenderAddress: []byte("two"), Value: big.NewInt(5), GasLimit: 9, Data: []byte("second")},
				},
			},
		},
	}

	want := &vm.OutputAccountApi{
		Address:      "6f6e65",
		Nonce:        7,
		Balance:      big.NewInt(19),
		BalanceDelta: big.NewInt(3),
		StorageUpdates: map[string]*vm.StorageUpdateApi{
			"6c6162656c": {Offset: []byte("label"), Data: []byte("text")},
		},
		OutputTransfers: []vm.OutputTransferApi{
			{SenderAddress: "6f6e65", Value: big.NewInt(4), GasLimit: 8, Data: []byte("first")},
			{SenderAddress: "74776f", Value: big.NewInt(5), GasLimit: 9, Data: []byte("second")},
		},
	}

	got := nf.convertVmOutputToApiResponse(input)
	require.Equal(t, map[string]*vm.OutputAccountApi{"6f6e65": want}, got.OutputAccounts)
	require.Equal(t, [][]byte{[]byte("summary")}, got.ReturnData)
	require.Equal(t, "ok", got.ReturnCode)
	require.Equal(t, "display", got.ReturnMessage)
	require.Equal(t, uint64(11), got.GasRemaining)
	require.Equal(t, big.NewInt(2), got.GasRefund)
	require.Empty(t, got.Logs)
}
