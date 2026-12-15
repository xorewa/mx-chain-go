package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x40V2DestinationDenied struct{}

func (*x40V2DestinationDenied) Error() string                            { return "synthetic native denial" }
func (*x40V2DestinationDenied) IsNativeDirectFTDestinationFailure() bool { return true }
func (*x40V2DestinationDenied) ReturnCode() vmcommon.ReturnCode          { return vmcommon.UserError }

type x40V2ReturnSpecimen struct{ calls int }

func (s *x40V2ReturnSpecimen) ExecuteDestinationSettlement(*transaction.Transaction, []byte,
	*vmcommon.ContractCallInput, uint64,
	func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	return nil, &x40V2DestinationDenied{}
}

func (s *x40V2ReturnSpecimen) ExecuteDestinationReturn(_ *transaction.Transaction, _ []byte,
	_ *vmcommon.ContractCallInput, _ uint64, observed error,
	baseline func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) error {
	var denied *x40V2DestinationDenied
	if !errors.As(observed, &denied) {
		return observed
	}
	s.calls++
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "synthetic native denial"}
	result, err := baseline(output, 290)
	if err != nil {
		return err
	}
	result.Data = []byte("DRWARefundEnvelope@01")
	return publish(output, result, 300, 3)
}

// The production return owner is exercised in process/drwa. This checks the
// V2 error constructor and its one native publication in a single call.
func TestC2JNativeDestinationFailureReturnThroughV2(t *testing.T) {
	w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
	owner := &x40V2ReturnSpecimen{}
	root, err := w.db.RootHash()
	require.NoError(t, err)
	code, err := w.sc.executeNativeDestinationSettlement(owner, tx, hash,
		&vmcommon.ContractCallInput{}, reserved)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, 1, owner.calls)
	require.Len(t, w.forwarded, 1)
	result := w.forwarded[0].(*smartContractResult.SmartContractResult)
	require.Equal(t, []byte("DRWARefundEnvelope@01"), result.Data)
	require.EqualValues(t, 290, result.GasLimit)
	require.Equal(t, tx.SndAddr, result.RcvAddr)
	require.Equal(t, tx.RcvAddr, result.SndAddr)
	require.Equal(t, hash, result.OriginalTxHash)
	require.Len(t, w.fees, 1)
	require.Equal(t, new(big.Int).SetUint64(300*tx.GasPrice), w.fees[0])
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after, "a failed destination may only publish its return")
}

// SYNTHETIC: the exclusive DRWA owner supplies the wrapped Data after the
// native denial has rolled back. This tests V2's sole-result publication and
// exact baseline preservation, not canonical source execution.
func TestC2JNativeDestinationReturnPublication(t *testing.T) {
	w, tx, hash, _ := claudeAcceptDestinationWorld(t)
	var epochs []uint32
	w.economics.epochFee = func(tx data.TransactionWithFeeHandler, gas uint64, epoch uint32) *big.Int {
		epochs = append(epochs, epoch)
		return new(big.Int).SetUint64(gas * tx.GetGasPrice())
	}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "synthetic native denial"}
	baseline, _ := w.sc.createSCRsWhenError(nil, hash, tx, output.ReturnCode.String(), []byte(output.ReturnMessage), 0)
	require.NotNil(t, baseline)
	baseline.GasLimit = 290
	baseline.GasPrice = tx.GasPrice
	baselineRaw, err := w.sc.marshalizer.Marshal(baseline)
	require.NoError(t, err)
	result := &smartContractResult.SmartContractResult{}
	require.NoError(t, w.sc.marshalizer.Unmarshal(result, baselineRaw))
	result.Data = []byte("DRWARefundEnvelope@01")
	root, err := w.db.RootHash()
	require.NoError(t, err)
	require.NoError(t, w.sc.publishNativeDestinationReturn(tx, hash, output, baselineRaw, result, 300, 3))
	require.Equal(t, []uint32{3}, epochs)
	require.Len(t, w.forwarded, 1)
	require.Equal(t, result.Data, w.forwarded[0].(*smartContractResult.SmartContractResult).Data)
	require.Equal(t, []*big.Int{new(big.Int).SetUint64(300 * tx.GasPrice)}, w.fees)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.True(t, bytes.Equal(root, after))

	wrong := *result
	wrong.Nonce++
	require.Error(t, w.sc.publishNativeDestinationReturn(tx, hash, output, baselineRaw, &wrong, 300, 3))
	require.Len(t, w.forwarded, 1)
	unaccounted := *output
	unaccounted.GasRemaining = 100
	require.Error(t, w.sc.publishNativeDestinationReturn(tx, hash, &unaccounted, baselineRaw, result, 300, 3),
		"unused destination gas cannot disappear from the native refund")
	require.Len(t, w.forwarded, 1)
}
