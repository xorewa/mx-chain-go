package processProxy

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryProxyCheckerResult(t *testing.T) {
	sentinel := errors.New("sample checker result")
	tx := &transaction.Transaction{Nonce: 7}
	calls := 0
	m := &testscommon.SCProcessorMock{CheckBuiltinFunctionIsExecutableCalled: func(n string, g data.TransactionHandler) error {
		calls++
		require.Equal(t, "sample", n)
		require.Same(t, tx, g)
		return sentinel
	}}
	p := &scProcessorProxy{processor: m}
	require.ErrorIs(t, p.CheckBuiltinFunctionIsExecutable("sample", tx), sentinel)
	require.Equal(t, 1, calls)
}
