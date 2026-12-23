package processorV2

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x64R50ReturnOrderProbe struct {
	*x40V2ReturnSpecimen
	mode  string
	calls int
}

var errX64ReturnOwnerRefused = errors.New("return owner refused")
var errX64ReturnOwnerUnavailable = errors.New("return owner unavailable")

type x64R50EmptyResultCodec struct{ marshal.Marshalizer }

func (c *x64R50EmptyResultCodec) Marshal(value interface{}) ([]byte, error) {
	if _, result := value.(*smartContractResult.SmartContractResult); result {
		return nil, nil
	}
	return c.Marshalizer.Marshal(value)
}

func (p *x64R50ReturnOrderProbe) ExecuteDestinationReturn(_ *transaction.Transaction, _ []byte,
	_ *vmcommon.ContractCallInput, reserved uint64, _ error,
	baseline func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) error {
	p.calls++
	denied := &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "synthetic native denial"}
	switch p.mode {
	case "without baseline":
		return nil
	case "nil output":
		_, err := baseline(nil, 290)
		return err
	case "zero baseline gas":
		_, err := baseline(denied, 0)
		return err
	case "success baseline":
		_, err := baseline(&vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, 290)
		return err
	case "publish first":
		return publish(denied, &smartContractResult.SmartContractResult{}, 300, 3)
	case "owner error":
		return errX64ReturnOwnerRefused
	case "local owner unavailable":
		return vm.DRWAConfigFault("native return owner unavailable", errX64ReturnOwnerUnavailable)
	}
	result, err := baseline(denied, 290)
	if err != nil {
		return err
	}
	switch p.mode {
	case "build twice":
		_, err = baseline(denied, 290)
		return err
	case "different output":
		return publish(&vmcommon.VMOutput{ReturnCode: vmcommon.UserError}, result, 300, 3)
	case "over reserved":
		return publish(denied, result, reserved+1, 3)
	}
	return errors.New("unknown test mode")
}

func TestQualX64R50DestinationReturnRequiresOneOrderedReservedPublication(t *testing.T) {
	for _, mode := range []string{
		"without baseline", "nil output", "zero baseline gas", "success baseline",
		"publish first", "build twice", "different output", "over reserved", "owner error", "local owner unavailable",
		"empty serialized baseline",
	} {
		t.Run(mode, func(t *testing.T) {
			w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
			if mode == "empty serialized baseline" {
				w.sc.marshalizer = &x64R50EmptyResultCodec{Marshalizer: w.sc.marshalizer}
			}
			owner := &x64R50ReturnOrderProbe{x40V2ReturnSpecimen: &x40V2ReturnSpecimen{}, mode: mode}
			root, err := w.db.RootHash()
			require.NoError(t, err)
			beforeForwarded, beforeFees := len(w.forwarded), len(w.fees)
			code, err := w.sc.executeNativeDestinationReturn(owner, tx, hash,
				&vmcommon.ContractCallInput{}, reserved, &x40V2DestinationDenied{})
			if mode == "owner error" {
				require.ErrorIs(t, err, errX64ReturnOwnerRefused)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			}
			if mode == "local owner unavailable" {
				require.ErrorIs(t, err, errX64ReturnOwnerUnavailable)
			}
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.Equal(t, 1, owner.calls)
			require.Len(t, w.forwarded, beforeForwarded, "a rejected return cannot publish an SCR")
			require.Len(t, w.fees, beforeFees, "a rejected return cannot charge a destination fee")
			after, rootErr := w.db.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, root, after)
		})
	}
}

func TestQualX64R50DestinationSettlementTestHookPreservesRefusal(t *testing.T) {
	w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
	owner := &x64R50ReturnOrderProbe{x40V2ReturnSpecimen: &x40V2ReturnSpecimen{}, mode: "without baseline"}
	beforeForwarded, beforeFees := len(w.forwarded), len(w.fees)
	code, err := NewTestScProcessor(w.sc).ExecuteNativeDestinationSettlementForTest(owner, tx, hash,
		&vmcommon.ContractCallInput{}, reserved)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Equal(t, 1, owner.calls)
	require.Len(t, w.forwarded, beforeForwarded)
	require.Len(t, w.fees, beforeFees)
}

func TestQualX64R50DestinationReturnRejectsMissingOriginalBeforeOwnerCall(t *testing.T) {
	w, tx, hash, reserved := claudeAcceptDestinationWorld(t)
	owner := &x64R50ReturnOrderProbe{x40V2ReturnSpecimen: &x40V2ReturnSpecimen{}, mode: "without baseline"}
	for _, tc := range []struct {
		name    string
		tx      *transaction.Transaction
		reserve uint64
		failure nativeDestinationFailure
	}{
		{name: "missing original", reserve: reserved, failure: &x40V2DestinationDenied{}},
		{name: "no prepaid destination", tx: tx, failure: &x40V2DestinationDenied{}},
		{name: "no native failure", tx: tx, reserve: reserved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, err := w.sc.executeNativeDestinationReturn(owner, tc.tx, hash,
				&vmcommon.ContractCallInput{}, tc.reserve, tc.failure)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.Zero(t, owner.calls, "invalid input cannot invoke the exclusive return owner")
			require.Empty(t, w.forwarded)
			require.Empty(t, w.fees)
		})
	}
}
