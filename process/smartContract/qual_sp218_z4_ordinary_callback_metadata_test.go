package smartContract

import (
	"testing"

	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryCallbackMetadata(t *testing.T) {
	original := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: []byte("caller"), GasPrice: 4, GasLocked: 7, OriginalTxHash: []byte("original"), CurrentTxHash: []byte("current")}, RecipientAddr: []byte("recipient")}
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 21}
	p := &scProcessor{}
	got := p.createVMInputWithAsyncCallBackAfterBuiltIn(original, out, &vmcommon.ParsedESDTTransfers{})
	require.Equal(t, original.CallerAddr, got.CallerAddr)
	require.Equal(t, original.RecipientAddr, got.RecipientAddr)
	require.Equal(t, original.OriginalTxHash, got.OriginalTxHash)
	require.Equal(t, original.CurrentTxHash, got.CurrentTxHash)
	require.Equal(t, vmData.AsynchronousCallBack, got.CallType)
	require.Equal(t, "callBack", got.Function)
	require.Equal(t, uint64(21), got.GasProvided)
	require.Equal(t, uint64(7), got.GasLocked)
	require.Equal(t, uint64(4), got.GasPrice)
	require.Zero(t, got.CallValue.Sign())
	require.Len(t, got.Arguments, 1)
	require.Empty(t, got.Arguments[0])
}
