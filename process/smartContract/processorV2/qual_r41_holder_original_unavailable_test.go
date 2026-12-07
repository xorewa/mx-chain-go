package processorV2

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Uninstalled native holder decision service: no authority, actual payment,
// or terminal continuation is available. The V2 processor must not select
// or execute it.
func TestQualR41V2HolderOriginalUnavailable(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	tx := &transaction.Transaction{Data: []byte(drwa.NativeHolderEligibilityFunction)}
	for _, owner := range []*drwa.NativeDirectHolderOwner{nil, {}} {
		sc.drwaDirectHolderOwner = owner
		require.False(t, sc.SelectDRWAHolderDecisionOriginal(tx))
		code, e := sc.ExecuteDRWAHolderDecisionOriginal(tx, nil, nil, nil)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
	}
	// No incomplete or failed VM result may enter the terminal side effects.
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallType: vmData.DirectCall, GasProvided: 10}}
	for _, output := range []*vmcommon.VMOutput{
		nil, {ReturnCode: vmcommon.ExecutionFailed}, {ReturnCode: vmcommon.Ok, GasRemaining: 10},
	} {
		called := false
		e := sc.finishNativeHolderDecisionOriginal(tx, nil, input, nil, output, NewFailureContext(), big.NewInt(0), big.NewInt(0), func() error {
			called = true
			return nil
		})
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
		require.False(t, called)
	}
}
