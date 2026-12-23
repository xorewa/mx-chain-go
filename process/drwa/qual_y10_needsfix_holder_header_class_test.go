package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type y10HolderHeaderFault struct {
	HeaderTimeSource
	fault error
}

func (s *y10HolderHeaderFault) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return nil, s.fault
}
func (s *y10HolderHeaderFault) GetAccountsAdapter() state.AccountsAdapter {
	return s.HeaderTimeSource.GetAccountsAdapter()
}
func (s *y10HolderHeaderFault) IsInterfaceNil() bool { return s == nil }

func TestY10HolderDecisionBuiltinKeepsHeaderReadClass(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	cause := errors.New("test evaluated header read failed")
	fault := vm.DRWALocalRecordFault("evaluated header", cause)
	setup := *w.setup
	setup.source = &y10HolderHeaderFault{HeaderTimeSource: w.setup.source, fault: fault}
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, &setup, w.a))
	function, err := container.Get(NativeHolderEligibilityFunction)
	require.NoError(t, err)

	root, journal := qualSP224State(t, w.n.store)
	output, refusal := function.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{Function: NativeHolderEligibilityFunction})
	require.Nil(t, output)
	require.ErrorIs(t, refusal, cause)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	after, count := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
