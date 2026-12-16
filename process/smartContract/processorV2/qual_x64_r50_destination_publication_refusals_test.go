package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50DestinationReturnPublicationRefusesChangedBaselineAndUnpaidOutput(t *testing.T) {
	for _, mode := range []string{
		"invalid baseline", "changed unvalidated code", "wrong envelope",
		"missing epoch fee owner", "negative epoch fee", "forwarder refusal",
	} {
		t.Run(mode, func(t *testing.T) {
			w, tx, hash, _ := claudeAcceptDestinationWorld(t)
			output := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "synthetic native denial"}
			baseline, _ := w.sc.createSCRsWhenError(nil, hash, tx, output.ReturnCode.String(), []byte(output.ReturnMessage), 0)
			require.NotNil(t, baseline)
			baseline.GasLimit, baseline.GasPrice = 290, tx.GasPrice
			baselineRaw, err := w.sc.marshalizer.Marshal(baseline)
			require.NoError(t, err)
			result := &smartContractResult.SmartContractResult{}
			require.NoError(t, w.sc.marshalizer.Unmarshal(result, baselineRaw))
			result.Data = []byte("DRWARefundEnvelope@01")
			failure := errors.New("native return forwarder unavailable")
			switch mode {
			case "invalid baseline":
				baselineRaw = []byte("not a native SCR")
			case "changed unvalidated code":
				result.Code = []byte("different")
			case "wrong envelope":
				result.Data = []byte("wrongEnvelope@01")
			case "missing epoch fee owner":
				w.sc.economicsFee = &economicsmocks.EconomicsHandlerMock{}
			case "negative epoch fee":
				w.economics.epochFee = func(data.TransactionWithFeeHandler, uint64, uint32) *big.Int { return big.NewInt(-1) }
			case "forwarder refusal":
				w.sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error { return failure }}
			}
			root, err := w.db.RootHash()
			require.NoError(t, err)
			beforeForwarded, beforeFees := len(w.forwarded), len(w.fees)
			err = w.sc.publishNativeDestinationReturn(tx, hash, output, baselineRaw, result, 300, 3)
			if mode == "forwarder refusal" {
				require.ErrorIs(t, err, failure)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			}
			require.Len(t, w.forwarded, beforeForwarded)
			require.Len(t, w.fees, beforeFees)
			after, rootErr := w.db.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, root, after, "refusal cannot change the destination state")
		})
	}
}
