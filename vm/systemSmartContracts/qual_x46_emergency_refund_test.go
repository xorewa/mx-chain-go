package systemSmartContracts

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x46RefundAcknowledger struct {
	*qualSP238Acknowledger
	payer []byte
}

func (o *x46RefundAcknowledger) AcknowledgeDRWAEmergencyRefund(_ state.AccountsAdapter,
	_ *vmcommon.ContractCallInput) (uint64, []byte, bool, error) {
	return o.completion, bytes.Clone(o.payer), true, o.err
}

func TestX46EmergencyCallbackReturnsOnlyAuthenticatedRefundBeneficiary(t *testing.T) {
	payer := bytes.Repeat([]byte{0x5d}, len(core.SystemAccountAddress))
	owner := &x46RefundAcknowledger{qualSP238Acknowledger: &qualSP238Acknowledger{
		publicClassifier: &publicClassifier{}, completion: 300}, payer: payer}
	_, context := qualSP234Contract(t, owner, core.FungibleESDT)
	callback := qualSP238Input(vmData.AsynchronousCallBack, "callBack", core.ESDTSCAddress)
	context.SetGasProvided(1000)
	output, err := context.executeDRWAESDTCall(callback, func() (*vmcommon.VMOutput, error) {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.FunctionNotFound}, nil
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, [][]byte{[]byte(vm.DRWAEmergencyRefundMarker), payer}, output.ReturnData)
	require.EqualValues(t, 700, context.GasLeft())
	require.Empty(t, owner.seen, "selected emergency outcome does not call generic acknowledgement")
	owner.err = errors.New("TEST ONLY malformed callback")
	_, err = context.executeDRWAESDTCall(callback, func() (*vmcommon.VMOutput, error) {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.FunctionNotFound}, nil
	})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, context.drwaExecutionError.Load(), "a refused callback must not latch the node")
}

func TestX46EmergencyCallbackBeneficiaryReachesPhysicalVMOutput(t *testing.T) {
	payer := bytes.Repeat([]byte{0x5d}, len(core.SystemAccountAddress))
	owner := &x46RefundAcknowledger{qualSP238Acknowledger: &qualSP238Acknowledger{
		publicClassifier: &publicClassifier{}, completion: 300}, payer: payer}
	contract, context := qualSP234Contract(t, owner, core.FungibleESDT)
	callback := qualSP238Input(vmData.AsynchronousCallBack, "callBack", core.ESDTSCAddress)
	context.SetGasProvided(1000)
	require.Equal(t, vmcommon.Ok, contract.Execute(callback))
	output := context.CreateVMOutput()
	require.Equal(t, [][]byte{[]byte(vm.DRWAEmergencyRefundMarker), payer}, output.ReturnData)
	require.EqualValues(t, 700, output.GasRemaining)
	require.Empty(t, owner.seen)
}
