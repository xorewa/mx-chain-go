package processorV2

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryContextMetadata(t *testing.T) {
	ctx := NewFailureContext()
	require.False(t, ctx.processFail)
	require.Zero(t, ctx.snapshot)
	ctx.makeSnaphot(7)
	ctx.setTxHash([]byte("sample"))
	ctx.setGasLocked(23)
	logs := []*vmcommon.LogEntry{{Identifier: []byte("sample")}}
	ctx.setLogs(logs)
	require.Equal(t, 7, ctx.snapshot)
	require.Equal(t, []byte("sample"), ctx.txHash)
	require.Equal(t, uint64(23), ctx.gasLocked)
	require.Equal(t, logs, ctx.logs)
	require.False(t, ctx.processFail)
}

func TestQualSP218Z4OrdinaryContextMessage(t *testing.T) {
	c := NewFailureContext()
	c.setMessage("sample")
	require.True(t, c.processFail)
	require.Equal(t, "sample", c.errorMessage)
	require.Equal(t, []byte("sample"), c.returnMessage)
	c.setMessagesFromError(errors.New("other"))
	require.Equal(t, "other", c.errorMessage)
	require.Equal(t, []byte("other"), c.returnMessage)
}
