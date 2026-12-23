package systemSmartContracts

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// SP2-38: the callback entry of the metachain ESDT system contract. A native
// callback is offered to the classifier's owner when that owner reads registry
// acknowledgements; what the owner takes is answered Ok and charged the
// completion work; everything else gets the contract's own answer. The owner
// here is a fixture; the real one is process/drwa's registration candidate.

type qualSP238Acknowledger struct {
	*publicClassifier
	completion uint64
	err        error
	seen       []*vmcommon.ContractCallInput
}

func (a *qualSP238Acknowledger) AcknowledgeDRWARegistryDelta(_ state.AccountsAdapter, input *vmcommon.ContractCallInput) (uint64, error) {
	a.seen = append(a.seen, input)
	return a.completion, a.err
}

func qualSP238Input(callType vmData.CallType, function string, recipient []byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.SystemAccountAddress), CallValue: big.NewInt(0),
		GasProvided: 1000, CallType: callType, Arguments: [][]byte{{0}, []byte("TOKEN-abcdef"), make([]byte, 8)}},
		RecipientAddr: recipient, Function: function}
}

// The factory integration fixture runs the real registry writer before its
// driver calls (qualSP238HRegisteredStore). These VM-only driver tests start
// after that write: the first operand is the registered token, and their
// classifier answers that the token is a member.
func qualSP238RegisteredDriverInput() *vmcommon.ContractCallInput {
	call := qualSP238Input(vmData.DirectCall, "DRWADriverFixture", core.ESDTSCAddress)
	call.Arguments[0] = bytes.Clone(qualSP234Token)
	return call
}

func TestQualSP238CallbackEntryOfTheESDTContract(t *testing.T) {
	owner := &qualSP238Acknowledger{publicClassifier: &publicClassifier{}, completion: 300}
	e, context := qualSP234Contract(t, owner, core.FungibleESDT)
	callback := qualSP238Input(vmData.AsynchronousCallBack, "callBack", core.ESDTSCAddress)

	// Taken by the owner: Ok, charged the completion work, nothing sent.
	context.SetGasProvided(1000)
	require.Equal(t, vmcommon.Ok, e.Execute(callback))
	require.Len(t, owner.seen, 1)
	require.EqualValues(t, 700, context.GasLeft())
	require.Empty(t, context.outputAccounts)
	require.Empty(t, context.returnMessage)

	// Not offered at all: the contract's own answer.
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"a direct call that names the callback": qualSP238Input(vmData.DirectCall, "callBack", core.ESDTSCAddress),
		"an asynchronous call, not a callback":  qualSP238Input(vmData.AsynchronousCall, "callBack", core.ESDTSCAddress),
		"a callback of another function name":   qualSP238Input(vmData.AsynchronousCallBack, "issue", core.ESDTSCAddress),
		"a callback addressed elsewhere":        qualSP238Input(vmData.AsynchronousCallBack, "callBack", bytes.Repeat([]byte{4}, 32)),
	} {
		context.SetGasProvided(1000)
		code := e.Execute(input)
		require.NotEqual(t, vmcommon.Ok, code, label)
		require.Len(t, owner.seen, 1, label)
		require.EqualValues(t, 1000, context.GasLeft(), label)
	}
	// Offered and not taken: the contract's own answer, nothing charged.
	owner.err = errors.New("not the acknowledgement of a member this node holds")
	context.SetGasProvided(1000)
	require.Equal(t, vmcommon.FunctionNotFound, e.Execute(callback))
	require.Len(t, owner.seen, 2)
	require.EqualValues(t, 1000, context.GasLeft())
	owner.err = nil

	// The physical VM's entry check, before the native prelude, never reads it.
	output, err := context.ExecuteDRWASystemCall(callback, func() (*vmcommon.VMOutput, error) {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError}, nil
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Len(t, owner.seen, 2)

	// Less gas than the completion work: the DRWA failure latch, not a silent Ok.
	owner.completion = 5000
	context.SetGasProvided(1000)
	require.Equal(t, vmcommon.ExecutionFailed, e.Execute(callback))

	// An owner that reads no acknowledgements, and a node without DRWA.
	plain, plainContext := qualSP234Contract(t, &publicClassifier{}, core.FungibleESDT)
	plainContext.SetGasProvided(1000)
	require.Equal(t, vmcommon.FunctionNotFound, plain.Execute(callback))
	native, nativeContext := qualSP234Contract(t, nil, core.FungibleESDT)
	nativeContext.SetGasProvided(1000)
	require.Equal(t, vmcommon.FunctionNotFound, native.Execute(callback))
	completion, taken, failure := nativeContext.acknowledgeDRWARegistryDelta(nil)
	require.False(t, taken)
	require.Zero(t, completion)
	require.NoError(t, failure)
}

// qualSP238Driver is a fixture owner of the driver operations.
type qualSP238Driver struct {
	*publicClassifier
	output    *vmcommon.VMOutput
	remaining uint64
	err       error
	available []uint64
}

func (d *qualSP238Driver) IsDRWARegistrationDriver(function string) bool {
	return function == "DRWADriverFixture"
}
func (d *qualSP238Driver) DriveDRWARegistration(_ state.AccountsAdapter, _ *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	d.available = append(d.available, available)
	return d.output, d.remaining, d.err
}

// The driver entry of the ESDT contract: the results the owner produced are
// added to the call's output with the context's own transfer indices, in the
// owner's order, and the gas the operation and its results took is taken from
// the call's gas.
func TestQualSP238DriverEntryOfTheESDTContract(t *testing.T) {
	first, second := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	produced := func() *vmcommon.VMOutput {
		return &vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{
			string(second): {Address: second, OutputTransfers: []vmcommon.OutputTransfer{
				{Index: 9, Value: big.NewInt(0), GasLimit: 40, Data: []byte("third")}, {Index: 4, Value: big.NewInt(0), GasLimit: 40, Data: []byte("first")}}},
			string(first): {Address: first, OutputTransfers: []vmcommon.OutputTransfer{{Index: 7, Value: big.NewInt(0), GasLimit: 40, Data: []byte("second")}}},
		}}
	}
	owner := &qualSP238Driver{publicClassifier: &publicClassifier{regulated: true}, output: produced(), remaining: 250}
	e, context := qualSP234Contract(t, owner, core.FungibleESDT)
	call := qualSP238RegisteredDriverInput()

	context.SetGasProvided(1000)
	require.Equal(t, vmcommon.Ok, e.Execute(call))
	require.Equal(t, []uint64{1000}, owner.available, "the owner is given the gas the call has left")
	require.EqualValues(t, 250, context.GasLeft())
	order := map[string]uint32{}
	for _, account := range context.outputAccounts {
		for _, transfer := range account.OutputTransfers {
			order[string(transfer.Data)] = transfer.Index
			require.EqualValues(t, 40, transfer.GasLimit)
		}
	}
	require.Len(t, order, 3)
	require.Less(t, order["first"], order["second"])
	require.Less(t, order["second"], order["third"])
	require.Equal(t, order["first"]+2, order["third"], "consecutive indices of this context")
	require.Len(t, context.outputAccounts[string(second)].OutputTransfers, 2)

	// Refusals: a user error, nothing added to the output.
	for label, change := range map[string]func(){
		"the owner refuses":                    func() { owner.err = errors.New("refused") },
		"the owner returns no output":          func() { owner.output = nil },
		"more gas left than the call had":      func() { owner.remaining = 1001 },
		"an output account that is no account": func() { owner.output.OutputAccounts["x"] = nil },
	} {
		owner.output, owner.remaining, owner.err = produced(), 250, nil
		change()
		fresh, freshContext := qualSP234Contract(t, owner, core.FungibleESDT)
		freshContext.SetGasProvided(1000)
		require.Equal(t, vmcommon.UserError, fresh.Execute(call), label)
		require.Equal(t, "DRWA registration driver operation refused", freshContext.returnMessage, label)
		for _, account := range freshContext.outputAccounts {
			require.Empty(t, account.OutputTransfers, label)
		}
	}
	owner.output, owner.remaining, owner.err = produced(), 250, nil

	// Not offered: another function, another contract, the VM's entry check,
	// an owner without the service, a node without DRWA.
	offered := len(owner.available)
	context.SetGasProvided(1000)
	require.Equal(t, vmcommon.FunctionNotFound, e.Execute(qualSP238Input(vmData.DirectCall, "DRWAUnknownDriver", core.ESDTSCAddress)))
	elsewhere, taken, driveErr := context.driveDRWARegistration(qualSP238Input(vmData.DirectCall, "DRWADriverFixture", second))
	require.NoError(t, driveErr)
	require.False(t, taken)
	require.Nil(t, elsewhere)
	_, taken, driveErr = context.driveDRWARegistration(nil)
	require.NoError(t, driveErr)
	require.False(t, taken)
	output, err := context.ExecuteDRWASystemCall(call, func() (*vmcommon.VMOutput, error) {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError}, nil
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Len(t, owner.available, offered)
	plain, plainContext := qualSP234Contract(t, &publicClassifier{}, core.FungibleESDT)
	plainContext.SetGasProvided(1000)
	require.Equal(t, vmcommon.FunctionNotFound, plain.Execute(call))
	native, nativeContext := qualSP234Contract(t, nil, core.FungibleESDT)
	nativeContext.SetGasProvided(1000)
	require.Equal(t, vmcommon.FunctionNotFound, native.Execute(call))
}
