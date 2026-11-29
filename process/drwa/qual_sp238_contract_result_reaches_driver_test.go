package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// PINNED AS IT IS (a finding for the owner's decision, not a statement of
// what the product should do): the registration's driver operations are not
// lease-bound, and a smart-contract RESULT whose sender is a smart-contract
// address reaches them.
//
// On the joined world's metachain processor, with the drivers installed as
// the factory installs them, a smart-contract result addressed to the ESDT
// system contract and naming DRWAOpenRegistrationReadiness for the world's
// token is processed for each call type a result can carry:
//
//   - CallType DirectCall, sender a contract address: the call passes the
//     drivers' entry check (direct call, no value, no transfer, the ESDT
//     contract as recipient - nothing about the caller) and REACHES the
//     readiness driver, shown by the driver's question to the node's family
//     record. It ends as a denial here only because this token's readiness is
//     already open.
//   - AsynchronousCall, ESDTTransferAndExecute, ExecOnDestByCaller: refused
//     before the driver's work; the family record is not asked.
//
// None is the fatal class. The result is executed by the metachain's SYSTEM
// VM (the processor's own call of it): no WASM host runs on this path.
//
// What this does NOT show: that a deployed WASM contract on a shard can make
// its cross-shard call arrive on the metachain as a DirectCall result - no
// contract is built or deployed here; the result is constructed by the test
// with a contract address as its sender.
func TestQualSP238ASmartContractResultFromAContractAddressReachesADriver(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	w.confirmEpoch()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	w.candidate.drivers = c.drivers
	contract := append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
	require.True(t, core.IsSmartContractAddress(contract))
	result := func(callType vmData.CallType) (vmcommon.ReturnCode, error, int) {
		before := c.families.asked
		code, err := w.processor.ProcessSmartContractResult(&smartContractResult.SmartContractResult{Value: big.NewInt(0),
			SndAddr: bytes.Clone(contract), RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: callType, GasPrice: w.tx.GasPrice,
			GasLimit: 60000000, PrevTxHash: []byte("previous"), OriginalTxHash: []byte("original"),
			Data: []byte(RegistrationReadinessFunctionName + "@" + hexEncode(j.e.token))})
		return code, err, c.families.asked - before
	}
	code, err, asked := result(vmData.DirectCall)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution), "never the fatal class")
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code, "the readiness of this token is already open")
	require.Equal(t, 1, asked, "PINNED: a direct-call result from a contract address reaches the readiness driver")

	for label, callType := range map[string]vmData.CallType{
		"an asynchronous call":       vmData.AsynchronousCall,
		"a transfer-and-execute":     vmData.ESDTTransferAndExecute,
		"an execution by the caller": vmData.ExecOnDestByCaller,
	} {
		code, err, asked = result(callType)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), label)
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Zero(t, asked, "%s: refused before the driver's work", label)
	}
}
