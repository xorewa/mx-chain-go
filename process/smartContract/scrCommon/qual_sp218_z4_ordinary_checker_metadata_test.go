package scrCommon

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/vmcommonMocks"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryCheckerCollectionMetadata(t *testing.T) {
	c := builtInFunctions.NewBuiltInFunctionContainer()
	attached := &vmcommonMocks.BuiltInFunctionExecutableStub{}
	plain := &mock.BuiltInFunctionStub{}
	require.NoError(t, c.Add("attached", attached))
	require.NoError(t, c.Add("plain", plain))
	got := CreateExecutableCheckersMap(c)
	require.Len(t, got, 1)
	require.Same(t, attached, got["attached"])
}
