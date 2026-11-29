package process

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/mock"
)

// SP2-38: the system VM's path of the regulated registration under a native
// call lease. Fixtures: the lease, the registration owner and the contract.

type qualSP238Lease struct {
	*qualD20CallLease
	request *vm.DRWARegistrationRequest
	err     error
	asked   int
}

func (l *qualSP238Lease) DRWARegistration(*vmcommon.ContractCallInput) (*vm.DRWARegistrationRequest, error) {
	l.asked++
	return l.request, l.err
}

type qualSP238Owner struct{ output *vmcommon.VMOutput }

func (*qualSP238Owner) IsInterfaceNil() bool                         { return false }
func (o *qualSP238Owner) DRWARegistrationOutput() *vmcommon.VMOutput { return o.output }

// qualSP238BareOwner registers but gives no completed output.
type qualSP238BareOwner struct{}

func (*qualSP238BareOwner) IsInterfaceNil() bool { return false }
func (*qualSP238BareOwner) RegisterTokenForAuthenticatedCreation(_, _, _, _, _, _, _, _ []byte, _ uint32,
	_ func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) error {
	return nil
}
func (*qualSP238Owner) RegisterTokenForAuthenticatedCreation(_, _, _, _, _, _, _, _ []byte, _ uint32,
	_ func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) error {
	return nil
}

type qualSP238Contract struct {
	*mock.SystemSCStub
	trace *[]string
	code  vmcommon.ReturnCode
	seen  *vm.DRWARegistrationRequest
}

func (c *qualSP238Contract) ExecuteDRWARegistration(_ *vmcommon.ContractCallInput, request *vm.DRWARegistrationRequest) vmcommon.ReturnCode {
	*c.trace = append(*c.trace, "register")
	c.seen = request
	return c.code
}

func qualSP238Input(function string) *vmcommon.ContractCallInput {
	input := qualD20CallInput()
	input.Function = function
	return input
}

// qualSP238Physical is qualD20Physical with a contract that has the
// registration entry (registers) or only Execute.
func qualSP238Physical(t *testing.T, registers bool, code vmcommon.ReturnCode) (*systemVM, *[]string, *qualSP238Contract) {
	t.Helper()
	trace := []string{}
	plain := &mock.SystemSCStub{ExecuteCalled: func(*vmcommon.ContractCallInput) vmcommon.ReturnCode {
		trace = append(trace, "execute")
		return vmcommon.Ok
	}}
	contract := &qualSP238Contract{SystemSCStub: plain, trace: &trace, code: code}
	stub := &mock.SystemEIStub{CleanCacheCalled: func() { trace = append(trace, "clean") },
		AddTxValueToSmartContractCalled: func(*big.Int, []byte) { trace = append(trace, "value") },
		GetContractCalled: func([]byte) (vm.SystemSmartContract, error) {
			trace = append(trace, "contract")
			if registers {
				return contract, nil
			}
			return plain, nil
		},
		CreateVMOutputCalled: func() *vmcommon.VMOutput {
			trace = append(trace, "output")
			return &vmcommon.VMOutput{GasRemaining: 23, GasRefund: big.NewInt(2)}
		}}
	args := createMockArguments()
	args.SystemEI = &qualSP238EI{&qualD20Prelude{stub, &trace}}
	s, err := NewSystemVM(args)
	require.NoError(t, err)
	return s, &trace, contract
}

type qualSP238EI struct{ *qualD20Prelude }

func (*qualSP238EI) GetReturnMessage() string { return "the endpoint's message" }

func qualSP238Run(t *testing.T, physical *systemVM, lease vm.DRWANativeCallLease, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	t.Helper()
	call := &drwaNativeCall{vm: physical, lease: lease, active: true, validated: true}
	require.NoError(t, physical.BindDRWANativeCall(call, input))
	return physical.RunSmartContractCallWithDRWA(input, call)
}

func TestQualSP238RegistrationEntersTheContractsRegistrationEntryOnly(t *testing.T) {
	request := func() *vm.DRWARegistrationRequest {
		return &vm.DRWARegistrationRequest{Owner: &qualSP238Owner{output: &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 19}},
			Issuer: bytes.Repeat([]byte{1}, 32), Family: []byte(core.FungibleESDT)}
	}
	lease := func(input *vmcommon.ContractCallInput) *qualSP238Lease {
		return &qualSP238Lease{qualD20CallLease: &qualD20CallLease{expected: qualSP238Input(input.Function)}, request: request()}
	}

	// The registration: no value prelude, never Execute, the node's request.
	physical, trace, contract := qualSP238Physical(t, true, vmcommon.Ok)
	input := qualSP238Input(vm.DRWARegistrationFunction)
	admitted := lease(input)
	output, err := qualSP238Run(t, physical, admitted, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Same(t, admitted.request.Owner.(*qualSP238Owner).output, output, "the owner's completed output, not one built by the VM")
	require.EqualValues(t, 19, output.GasRemaining)
	require.Equal(t, []string{"clean", "address", "gas", "contract", "register"}, *trace, "no second output is built")
	require.Same(t, admitted.request, contract.seen)
	require.Equal(t, 1, admitted.asked)

	// A lease without the registration service: an execution failure, nothing entered.
	physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
	output, err = qualSP238Run(t, physical, &qualD20CallLease{expected: qualSP238Input(vm.DRWARegistrationFunction)}, input)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, output)
	require.Empty(t, *trace)

	// The node refuses the request: a user error of the call, the contract not entered.
	for label, change := range map[string]func(*qualSP238Lease){
		"the lease refuses":       func(l *qualSP238Lease) { l.err = errors.New("closed") },
		"no request":              func(l *qualSP238Lease) { l.request = nil },
		"a request without owner": func(l *qualSP238Lease) { l.request.Owner = nil },
	} {
		physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
		refusing := lease(input)
		change(refusing)
		output, err = qualSP238Run(t, physical, refusing, input)
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, output.ReturnCode, label)
		require.Equal(t, "DRWA registration refused", output.ReturnMessage, label)
		require.Zero(t, output.GasRemaining, label)
		require.Equal(t, []string{"clean", "address", "gas", "contract"}, *trace, label)
	}

	// An owner that gives no completed output, none, or one that is not a
	// success: an execution failure after the contract ran.
	for label, owner := range map[string]vm.DRWARegistrationOwner{
		"an owner without the output service": &qualSP238BareOwner{},
		"no output":                           &qualSP238Owner{},
		"an output that is not a success":     &qualSP238Owner{output: &vmcommon.VMOutput{ReturnCode: vmcommon.UserError}},
	} {
		physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
		incomplete := lease(input)
		incomplete.request.Owner = owner
		output, err = qualSP238Run(t, physical, incomplete, input)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, label)
		require.Nil(t, output, label)
		require.Equal(t, []string{"clean", "address", "gas", "contract", "register"}, *trace, label)
	}

	// The contract refuses: its code and message, no output of the call.
	physical, trace, _ = qualSP238Physical(t, true, vmcommon.UserError)
	output, err = qualSP238Run(t, physical, lease(input), input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Equal(t, "the endpoint's message", output.ReturnMessage)
	require.Equal(t, []string{"clean", "address", "gas", "contract", "register"}, *trace)

	// A contract without the registration entry: an execution failure.
	physical, trace, _ = qualSP238Physical(t, false, vmcommon.Ok)
	output, err = qualSP238Run(t, physical, lease(input), input)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, output)
	require.Equal(t, []string{"clean", "address", "gas", "contract"}, *trace)

	// Any other function, and the same name at another contract, take the
	// ordinary path with the value prelude and Execute.
	for label, other := range map[string]*vmcommon.ContractCallInput{
		"another function": qualSP238Input("issue"),
		"another contract": func() *vmcommon.ContractCallInput {
			i := qualSP238Input(vm.DRWARegistrationFunction)
			i.RecipientAddr = bytes.Clone(vm.GovernanceSCAddress)
			return i
		}(),
	} {
		physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
		ordinary := &qualSP238Lease{qualD20CallLease: &qualD20CallLease{expected: other}, request: request()}
		output, err = qualSP238Run(t, physical, ordinary, other)
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, label)
		require.Equal(t, []string{"clean", "address", "value", "gas", "contract", "execute", "output"}, *trace, label)
		require.Zero(t, ordinary.asked, label)
	}
}

func TestQualSP238RegistrationAtAnUnknownContract(t *testing.T) {
	trace := []string{}
	stub := &mock.SystemEIStub{GetContractCalled: func([]byte) (vm.SystemSmartContract, error) { return nil, errors.New("absent") }}
	args := createMockArguments()
	args.SystemEI = &qualD20Prelude{stub, &trace}
	physical, err := NewSystemVM(args)
	require.NoError(t, err)
	input := qualSP238Input(vm.DRWARegistrationFunction)
	output, err := qualSP238Run(t, physical, &qualSP238Lease{qualD20CallLease: &qualD20CallLease{expected: qualSP238Input(vm.DRWARegistrationFunction)}}, input)
	require.ErrorIs(t, err, vm.ErrUnknownSystemSmartContract)
	require.Nil(t, output)
}

type qualSP238IntentLease struct {
	*qualD20CallLease
	gas   uint64
	err   error
	asked int
}

func (l *qualSP238IntentLease) RetainDRWABootstrapIntent(*vmcommon.ContractCallInput) (uint64, error) {
	l.asked++
	return l.gas, l.err
}

// qualSP238GasEI is the test context with a gas budget.
type qualSP238GasEI struct {
	*qualD20Prelude
	left uint64
}

func (e *qualSP238GasEI) UseGas(gas uint64) error {
	*e.trace = append(*e.trace, "use")
	if gas > e.left {
		return vm.ErrNotEnoughGas
	}
	e.left -= gas
	return nil
}

// SP2-38: the bootstrap intent under a native call lease is run by the lease's
// node: no value prelude, no contract, the retention's gas taken from the call.
func TestQualSP238BootstrapIntentIsRunByTheLeasesNode(t *testing.T) {
	physical := func(left uint64) (*systemVM, *[]string) {
		trace := []string{}
		stub := &mock.SystemEIStub{CleanCacheCalled: func() { trace = append(trace, "clean") },
			AddTxValueToSmartContractCalled: func(*big.Int, []byte) { trace = append(trace, "value") },
			GetContractCalled: func([]byte) (vm.SystemSmartContract, error) {
				trace = append(trace, "contract")
				return &mock.SystemSCStub{ExecuteCalled: func(*vmcommon.ContractCallInput) vmcommon.ReturnCode {
					trace = append(trace, "execute")
					return vmcommon.Ok
				}}, nil
			},
			CreateVMOutputCalled: func() *vmcommon.VMOutput {
				trace = append(trace, "output")
				return &vmcommon.VMOutput{GasRemaining: 23, GasRefund: big.NewInt(2)}
			}}
		args := createMockArguments()
		args.SystemEI = &qualSP238GasEI{&qualD20Prelude{stub, &trace}, left}
		s, err := NewSystemVM(args)
		require.NoError(t, err)
		return s, &trace
	}
	input := qualSP238Input(vm.DRWABootstrapIntentFunction)
	lease := func() *qualSP238IntentLease {
		return &qualSP238IntentLease{qualD20CallLease: &qualD20CallLease{expected: qualSP238Input(vm.DRWABootstrapIntentFunction)}, gas: 7}
	}

	vmWith, trace := physical(10)
	admitted := lease()
	output, err := qualSP238Run(t, vmWith, admitted, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, []string{"clean", "address", "gas", "use", "output"}, *trace, "no value prelude, no contract")
	require.Equal(t, 1, admitted.asked)

	// The node refuses: a user error, no gas taken for the retention.
	vmWith, trace = physical(10)
	refusing := lease()
	refusing.err = errors.New("refused")
	output, err = qualSP238Run(t, vmWith, refusing, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Equal(t, "DRWA bootstrap intent refused", output.ReturnMessage)
	require.Equal(t, []string{"clean", "address", "gas"}, *trace)

	// The retention costs more than the call has: out of gas, no output.
	vmWith, trace = physical(6)
	output, err = qualSP238Run(t, vmWith, lease(), input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.OutOfGas, output.ReturnCode)
	require.Equal(t, []string{"clean", "address", "gas", "use"}, *trace)

	// A lease without the service: an execution failure, nothing entered.
	vmWith, trace = physical(10)
	output, err = qualSP238Run(t, vmWith, &qualD20CallLease{expected: qualSP238Input(vm.DRWABootstrapIntentFunction)}, input)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, output)
	require.Empty(t, *trace)

	// The same name at another contract takes the ordinary path.
	vmWith, trace = physical(10)
	other := qualSP238Input(vm.DRWABootstrapIntentFunction)
	other.RecipientAddr = bytes.Clone(vm.GovernanceSCAddress)
	ordinary := &qualSP238IntentLease{qualD20CallLease: &qualD20CallLease{expected: other}}
	output, err = qualSP238Run(t, vmWith, ordinary, other)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, []string{"clean", "address", "value", "gas", "contract", "execute", "output"}, *trace)
	require.Zero(t, ordinary.asked)
}

type qualSP238OperationLease struct {
	*qualD20CallLease
	output *vmcommon.VMOutput
	err    error
	asked  int
}

func (l *qualSP238OperationLease) RunDRWALeaseOperation(*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	l.asked++
	return l.output, l.err
}

// SP2-38: any other lease-bound operation of the ESDT contract is run by the
// lease's node: no value prelude, no contract; its output is the call's.
func TestQualSP238LeaseOperationIsRunByTheLeasesNode(t *testing.T) {
	require.True(t, vm.IsDRWALeaseOperation(vm.DRWAActivationFunction))
	input := qualSP238Input(vm.DRWAActivationFunction)
	lease := func(output *vmcommon.VMOutput, err error) *qualSP238OperationLease {
		return &qualSP238OperationLease{qualD20CallLease: &qualD20CallLease{expected: qualSP238Input(vm.DRWAActivationFunction)}, output: output, err: err}
	}
	good := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - 1}

	physical, trace, _ := qualSP238Physical(t, true, vmcommon.Ok)
	admitted := lease(good, nil)
	output, err := qualSP238Run(t, physical, admitted, input)
	require.NoError(t, err)
	require.Same(t, good, output)
	require.Equal(t, []string{"clean", "address", "gas"}, *trace, "no value prelude, no contract, no second output")
	require.Equal(t, 1, admitted.asked)

	physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
	output, err = qualSP238Run(t, physical, lease(nil, errors.New("refused")), input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Equal(t, "DRWA operation refused", output.ReturnMessage)
	require.Equal(t, []string{"clean", "address", "gas"}, *trace)

	for label, bad := range map[string]*vmcommon.VMOutput{
		"no output":                  nil,
		"not a success":              {ReturnCode: vmcommon.UserError},
		"more gas than the call had": {ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided + 1},
	} {
		physical, _, _ = qualSP238Physical(t, true, vmcommon.Ok)
		output, err = qualSP238Run(t, physical, lease(bad, nil), input)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, label)
		require.Nil(t, output, label)
	}

	// A lease without the service; the same name at another contract.
	physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
	output, err = qualSP238Run(t, physical, &qualD20CallLease{expected: qualSP238Input(vm.DRWAActivationFunction)}, input)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, output)
	require.Empty(t, *trace)
	physical, trace, _ = qualSP238Physical(t, true, vmcommon.Ok)
	other := qualSP238Input(vm.DRWAActivationFunction)
	other.RecipientAddr = bytes.Clone(vm.GovernanceSCAddress)
	ordinary := &qualSP238OperationLease{qualD20CallLease: &qualD20CallLease{expected: other}, output: good}
	output, err = qualSP238Run(t, physical, ordinary, other)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, []string{"clean", "address", "value", "gas", "contract", "execute", "output"}, *trace)
	require.Zero(t, ordinary.asked)
}
