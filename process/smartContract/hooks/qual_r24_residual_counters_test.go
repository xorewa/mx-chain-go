package hooks_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These hook entry points are counter readers/delegates, not admission.
// The execution dependency always refuses; no supply or value effect occurs.
func TestQualR24ResidualNativeCounterDelegation(t *testing.T) {
	args := createMockBlockChainHookArgs()
	var events []string
	active := false
	args.DRWABuiltInAdmission = &qualSP225HookAdmission{events: &events, err: vm.ErrDRWAExecution}
	args.DRWABuiltInEnforcedAt = func(uint32, uint64) bool { return active }
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.MaxBlockchainHookCountersFlag)
	counterErr := errors.New("counter limit observed")
	var seen []string
	args.Counter = &testscommon.BlockChainHookCounterStub{ProcessMaxBuiltInCountersCalled: func(input *vmcommon.ContractCallInput) error {
		seen = append(seen, input.Function)
		return counterErr
	}}
	h, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()); require.NoError(t, args.DataPool.Close()) })
	input := func(name string) *vmcommon.ContractCallInput { return &vmcommon.ContractCallInput{Function: name} }
	require.ErrorIs(t, h.CheckDRWADirectHolderBuiltinCounters(nil), vm.ErrDRWAExecution)
	require.ErrorIs(t, h.CheckDRWAInitialSupplyBuiltinCounters(nil), vm.ErrDRWAExecution)
	require.ErrorIs(t, h.CheckDRWADirectHolderBuiltinCounters(input(core.BuiltInFunctionESDTTransfer)), vm.ErrDRWAExecution)
	require.ErrorIs(t, h.CheckDRWAInitialSupplyBuiltinCounters(input("DRWASupplyChange")), vm.ErrDRWAExecution)
	require.Empty(t, seen)
	active = true
	require.ErrorIs(t, h.CheckDRWADirectHolderBuiltinCounters(input("unrelated")), vm.ErrDRWAExecution)
	require.ErrorIs(t, h.CheckDRWAInitialSupplyBuiltinCounters(input("unrelated")), vm.ErrDRWAExecution)
	require.ErrorIs(t, h.CheckDRWAInitialSupplyBuiltinCounters(input("DRWASupplyChange")), vm.ErrDRWAExecution)
	require.Empty(t, seen)
	// Only register the inert test dependency for the counter lookup. Its
	// execution method must never run in a counter observation.
	require.NoError(t, args.BuiltInFunctions.Add("DRWASupplyChange", &mock.BuiltInFunctionStub{ProcessBuiltinFunctionCalled: func(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
		t.Fatal("counter observation executed a builtin")
		return nil, vm.ErrDRWAExecution
	}}))
	for _, name := range []string{core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTNFTTransfer, core.BuiltInFunctionMultiESDTNFTTransfer} {
		require.ErrorIs(t, h.CheckDRWADirectHolderBuiltinCounters(input(name)), counterErr)
	}
	require.ErrorIs(t, h.CheckDRWAInitialSupplyBuiltinCounters(input("DRWASupplyChange")), counterErr)
	require.Equal(t, []string{core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTNFTTransfer, core.BuiltInFunctionMultiESDTNFTTransfer, "DRWASupplyChange"}, seen)
	require.Empty(t, events)
}
