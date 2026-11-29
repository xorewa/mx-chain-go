package hooks

import (
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// An inert label-only stub. Other interface methods are not used.
type qualSP218Z2DisplayNames struct {
	vmcommon.BuiltInFunctionContainer
	names vmcommon.FunctionNames
}

func (s *qualSP218Z2DisplayNames) Keys() vmcommon.FunctionNames { return s.names }

// Verify only the descriptor getters of a detached ordinary component holder.
// No real registry, function lookup, execution, or node is involved.
func TestQualSP218Z2OrdinaryDescriptorMetadata(t *testing.T) {
	names := &qualSP218Z2DisplayNames{names: vmcommon.FunctionNames{"label-a": {}, "label-b": {}}}
	holder := &BlockChainHookImpl{
		builtInFunctions: names,
		shardCoordinator: &testscommon.ShardsCoordinatorMock{NoShards: 7},
	}
	require.Equal(t, vmcommon.FunctionNames{"label-a": {}, "label-b": {}}, holder.GetBuiltinFunctionNames())
	require.Same(t, names, holder.GetBuiltinFunctionsContainer())
	require.Equal(t, uint32(7), holder.NumberOfShards())
}
