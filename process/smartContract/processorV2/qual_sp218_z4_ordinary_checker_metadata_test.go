package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/vmcommonMocks"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryCheckerResultPropagation(t *testing.T) {
	sentinel := errors.New("sample checker result")
	calls := 0
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = smartContract.NewArgumentParser()
	checker := &vmcommonMocks.BuiltInFunctionExecutableStub{CheckIsExecutableCalled: func(a []byte, value *big.Int, b []byte, gas uint64, params [][]byte) error {
		calls++
		require.Equal(t, []byte("sender"), a)
		require.Equal(t, []byte("receiver"), b)
		require.Zero(t, value.Sign())
		require.Equal(t, uint64(25), gas)
		require.Equal(t, [][]byte{[]byte("abc")}, params)
		return sentinel
	}}
	require.NoError(t, args.BuiltInFunctions.Add("sample", checker))
	p, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	tx := &transaction.Transaction{SndAddr: []byte("sender"), RcvAddr: []byte("receiver"), Value: big.NewInt(0), Data: []byte("sample@616263"), GasLimit: 25}
	require.ErrorIs(t, p.CheckBuiltinFunctionIsExecutable("sample", tx), sentinel)
	require.Equal(t, 1, calls)
}
