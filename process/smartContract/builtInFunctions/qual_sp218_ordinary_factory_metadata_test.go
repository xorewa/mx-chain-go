package builtInFunctions

import (
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Standard-token factory construction with the untouched upstream mock configuration.
// This exercises construction and metadata only, not any built-in execution.
func TestQualSP218OrdinaryFactoryMetadata(t *testing.T) {
	factory, err := CreateBuiltInFunctionsFactory(createMockArguments())
	require.NoError(t, err)
	require.NotNil(t, factory)
	require.Len(t, factory.BuiltInFunctionContainer().Keys(), 42)
	require.NoError(t, factory.SetPayableHandler(&testscommon.BlockChainHookStub{}))
	require.False(t, factory.BuiltInFunctionContainer().IsInterfaceNil())
	require.False(t, factory.NFTStorageHandler().IsInterfaceNil())
	require.False(t, factory.ESDTGlobalSettingsHandler().IsInterfaceNil())
}
