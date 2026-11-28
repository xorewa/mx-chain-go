package facade

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/facade/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exercise only the local projection of ordinary token-event display DTOs.
// No API endpoint, query, VM call, output account, or transaction exists here.
func TestQualSP218Z2OrdinaryLogProjection(t *testing.T) {
	facade := &nodeFacade{node: &mock.NodeStub{}}
	input := &vmcommon.VMOutput{
		ReturnCode: vmcommon.Ok,
		ReturnData: [][]byte{[]byte("report")},
		Logs: []*vmcommon.LogEntry{
			{Identifier: []byte("ESDTTransfer"), Address: []byte("one"),
				Topics: [][]byte{[]byte("DEMO")}, Data: [][]byte{[]byte("first"), []byte("second")}},
			{Identifier: []byte("ESDTTransfer"), Address: []byte("two"),
				Topics: [][]byte{[]byte("ORC")}, Data: [][]byte{[]byte("third")}},
		},
	}
	want := []*vm.LogEntryApi{
		{Identifier: []byte("ESDTTransfer"), Address: "6f6e65",
			Topics: [][]byte{[]byte("DEMO")}, Data: []byte("first"), AdditionalData: [][]byte{[]byte("first"), []byte("second")}},
		{Identifier: []byte("ESDTTransfer"), Address: "74776f",
			Topics: [][]byte{[]byte("ORC")}, Data: []byte("third"), AdditionalData: [][]byte{[]byte("third")}},
	}

	result := facade.convertVmOutputToApiResponse(input)
	require.Equal(t, [][]byte{[]byte("report")}, result.ReturnData)
	require.Equal(t, vmcommon.Ok.String(), result.ReturnCode)
	require.Equal(t, want, result.Logs)
	require.Empty(t, result.OutputAccounts)
}
