package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The native economic refund, not the retained gas-unit record, must reach
// the payer selected by the authenticated emergency outcome. A normal or
// inconsistent callback retains the upstream recipient.
func TestX46EmergencyCallbackRefundBeneficiary(t *testing.T) {
	payer := bytes.Repeat([]byte{0x5d}, len(core.SystemAccountAddress))
	other := bytes.Repeat([]byte{0x37}, len(payer))
	sc := &scProcessor{economicsFee: &economicsmocks.EconomicsHandlerMock{
		ComputeFeeForProcessingCalled: func(_ data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return new(big.Int).SetUint64(gas)
		},
	}}
	callback := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: other,
		RcvAddr: bytes.Clone(core.ESDTSCAddress), OriginalSender: bytes.Clone(payer),
		OriginalTxHash: bytes.Repeat([]byte{1}, 32), GasPrice: 1, CallType: vmData.AsynchronousCallBack}
	for _, tc := range []struct {
		name   string
		marker [][]byte
		want   []byte
	}{
		{"authenticated emergency", [][]byte{[]byte(vm.DRWAEmergencyRefundMarker), payer}, payer},
		{"ordinary callback", nil, core.ESDTSCAddress},
		{"wrong beneficiary", [][]byte{[]byte(vm.DRWAEmergencyRefundMarker), other}, core.ESDTSCAddress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 7, ReturnData: tc.marker}
			refund, relayer := sc.createSCRForSenderAndRelayer(output, callback, bytes.Repeat([]byte{2}, 32), vmData.AsynchronousCallBack)
			require.Nil(t, relayer)
			require.Equal(t, tc.want, refund.RcvAddr)
			require.Equal(t, big.NewInt(7), refund.Value)
			if bytes.Equal(tc.want, payer) {
				require.Empty(t, output.ReturnData)
			}
		})
	}
}
