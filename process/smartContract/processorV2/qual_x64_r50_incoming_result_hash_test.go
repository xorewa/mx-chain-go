package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50IncomingResultHashFailureHasNoNativeEffects(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	effects := fresh19ObserveFailureEffects(&args)
	ownerCalls := 0
	args.DRWADirectHolderOwner = &fresh19IncomingOwner{check: func(*smartContractResult.SmartContractResult, []byte) (bool, error) {
		ownerCalls++
		return true, nil
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	cause := errors.New("incoming result cannot be hashed")
	sc.marshalizer = &fresh19FailureMarshalizer{Marshalizer: args.Marshalizer, fail: func(interface{}) ([]byte, error) {
		return nil, cause
	}}
	code, err := sc.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: big.NewInt(0)})
	require.ErrorIs(t, err, cause)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, ownerCalls)
	require.Empty(t, *effects)
}
