package scrCommon

import (
	"testing"

	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryEmptyCheckerCollection(t *testing.T) {
	container := builtInFunctions.NewBuiltInFunctionContainer()
	got := CreateExecutableCheckersMap(container)
	require.NotNil(t, got)
	require.Empty(t, got)
}
