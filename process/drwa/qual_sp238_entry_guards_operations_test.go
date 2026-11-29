package drwa

import (
	"bytes"
	"math/big"
	"testing"

	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238CallChanges are the single changes of a lease operation's call that
// its entry check refuses: one property of the input wrong, or one part of
// the call missing. arguments is the operation's own argument count.
func sp238CallChanges() map[string]func(call *LeaseOperationCall) {
	input := func(change func(input *vmcommon.ContractCallInput)) func(call *LeaseOperationCall) {
		return func(call *LeaseOperationCall) {
			copied := *call.Input
			copied.Arguments = append([][]byte{}, call.Input.Arguments...)
			change(&copied)
			call.Input = &copied
		}
	}
	return map[string]func(call *LeaseOperationCall){
		"no input":          func(call *LeaseOperationCall) { call.Input = nil },
		"another function":  input(func(i *vmcommon.ContractCallInput) { i.Function = "another" }),
		"not a direct call": input(func(i *vmcommon.ContractCallInput) { i.CallType = vmData.AsynchronousCall }),
		"another recipient": input(func(i *vmcommon.ContractCallInput) { i.RecipientAddr = bytes.Repeat([]byte{9}, 32) }),
		"no value":          input(func(i *vmcommon.ContractCallInput) { i.CallValue = nil }),
		"a value of one":    input(func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) }),
		"a transfer attached": input(func(i *vmcommon.ContractCallInput) {
			i.ESDTTransfers = []*vmcommon.ESDTTransfer{{ESDTValue: big.NewInt(1), ESDTTokenName: []byte("TOKEN-abcdef")}}
		}),
		"one argument fewer": input(func(i *vmcommon.ContractCallInput) { i.Arguments = i.Arguments[:len(i.Arguments)-1] }),
		"one argument more":  input(func(i *vmcommon.ContractCallInput) { i.Arguments = append(i.Arguments, []byte("more")) }),
		"no operation":       func(call *LeaseOperationCall) { call.Operation = nil },
		"no context":         func(call *LeaseOperationCall) { call.Context = nil },
		"no boundary":        func(call *LeaseOperationCall) { call.Boundary = nil },
	}
}

// Found by the mutation self-audit (block 1, M2): the entry checks of the
// withdrawal and of the unused-intent cancellation. Inside the lease's own
// call of the operation - the world's transaction through the processor -
// the operation is first given that call with exactly ONE property wrong or
// ONE part missing: each is refused at the entry check, with the bare error
// and without a panic. Then the unchanged call runs and succeeds, so no
// refused call left anything behind. (The price is in
// TestQualSP238WithdrawalAndCancellationAtExactlyTheirPrice.)
func TestQualSP238WithdrawalAndCancellationRefuseEachEntryConditionAlone(t *testing.T) {
	run := func(w *sp238Withdrawal, name string) {
		operation := w.w.candidate.operations.run[name]
		refused := 0
		w.w.candidate.operations.run[name] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			for label, change := range sp238CallChanges() {
				changed := call
				change(&changed)
				var output *vmcommon.VMOutput
				var err error
				require.NotPanics(t, func() { output, err = operation(changed) }, "%s: %s", name, label)
				require.Nil(t, output, "%s: %s", name, label)
				require.True(t, err == ErrRegistrationIngress, "%s: %s: the bare error of the entry check, got %v", name, label, err)
				refused++
			}
			return operation(call)
		}
		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code, "%s: the unchanged call, after twelve refused ones", name)
		require.Equal(t, 12, refused, name)
	}
	withdrawal := sp238WithdrawalNew(t, 0, nil, nil)
	withdrawal.arm(3000000)
	run(withdrawal, AdmissionWithdrawalFunctionName)
	require.NotEmpty(t, withdrawal.withdrawn())

	cancellation := sp238CancellationNew(t, 0, nil, nil)
	cancellation.armCancellation(3000000)
	run(cancellation, IntentCancellationFunctionName)
}

// The bootstrap intent's entry check (same finding), called directly: the
// world's own call with exactly one part missing or one property wrong is
// refused with the bare error; the unchanged call passes that check, and
// through the processor it is accepted.
func TestQualSP238BootstrapIntentRefusesEachEntryConditionAlone(t *testing.T) {
	r := sp238IntentNew(t, 0, nil)
	ingress := r.install()
	require.Equal(t, vm.DRWABootstrapIntentFunction, sp238DirectInput(t, r).Function)
	for label, change := range map[string]func(l *registrationNativeLease, input **vmcommon.ContractCallInput){
		"no candidate": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.candidate = nil },
		"a candidate without a writer": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) {
			candidate := *l.candidate
			candidate.writer = nil
			l.candidate = &candidate
		},
		"a writer without a state": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) {
			candidate, writer := *l.candidate, *l.candidate.writer
			writer.state = nil
			candidate.writer = &writer
			l.candidate = &candidate
		},
		"no binding":   func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.binding = nil },
		"no operation": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.operation = nil },
		"no context":   func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.context = nil },
		"no input":     func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) { *input = nil },
		"another function": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).Function = vm.DRWARegistrationFunction
		},
		"not a direct call": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).CallType = vmData.AsynchronousCall
		},
		"another recipient": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).RecipientAddr = bytes.Repeat([]byte{9}, 32)
		},
		"no value": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) { (*input).CallValue = nil },
		"a value of one": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).CallValue = big.NewInt(1)
		},
		"a transfer attached": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).ESDTTransfers = []*vmcommon.ESDTTransfer{{ESDTValue: big.NewInt(1), ESDTTokenName: []byte("TOKEN-abcdef")}}
		},
		"one argument": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).Arguments = (*input).Arguments[:1]
		},
		"three arguments": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).Arguments = append((*input).Arguments, []byte("more"))
		},
		"a caller of 31 bytes": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).CallerAddr = (*input).CallerAddr[:31]
		},
	} {
		lease, input := sp238DirectLease(t, r), sp238DirectInput(t, r)
		change(lease, &input)
		var gas uint64
		var err error
		require.NotPanics(t, func() { gas, err = ingress.intent(lease, input) }, label)
		require.Zero(t, gas, label)
		require.True(t, err == ErrRegistrationIngress, "%s: the bare error of the entry check, got %v", label, err)
	}
	_, err := ingress.intent(nil, sp238DirectInput(t, r))
	require.True(t, err == ErrRegistrationIngress, "no lease")
	_, err = (*RegistrationIngress)(nil).intent(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.True(t, err == ErrRegistrationIngress, "no ingress")
	unpriced := *ingress
	unpriced.args.IntentGas = 0
	_, err = unpriced.intent(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.True(t, err == ErrRegistrationIngress, "an ingress without an intent price")

	// The unchanged direct call passes the entry check: it is refused only
	// further on, WITH a cause - the intent's writes need the lease's native
	// context, which exists only inside the processor's call.
	_, err = ingress.intent(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.ErrorIs(t, err, ErrRegistrationIngress)
	require.False(t, err == ErrRegistrationIngress, "the unchanged call is not refused at the entry check")
	// Control: the same call through the processor is accepted and leaves
	// the OPEN record, after all the refused ones.
	code, runErr := r.run()
	require.NoError(t, runErr)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, "OPEN", r.status())
}

// AdmissionFor's entry check (same finding): inside a lease operation of a
// registered token, the call with exactly one part missing is refused with
// the bare error; the unchanged call then gives the admission.
func TestQualSP238AdmissionForRefusesEachEntryConditionAlone(t *testing.T) {
	token := []byte("TOKEN-abcdef")
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(0), certificates: &sp238Certificates{}, intentGas: 5000000}
	r := sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), token))
		sp238Put(t, accounts, append([]byte(registrationAssociationPrefix), token...),
			qualRecordFrame(token, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, ReservedManagerAddress()))
		sp238Put(t, accounts, append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, r.ctx.intentID, []byte("BootstrapDeny")))
	}, func(*sp238Registration) []byte { return []byte(vm.DRWAActivationFunction + "@" + hexEncode(token)) })
	ingress := r.install()
	refused, admitted := 0, false
	r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
		vm.DRWAActivationFunction: func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			for label, change := range map[string]func(call *LeaseOperationCall){
				"no candidate": func(call *LeaseOperationCall) { call.candidate = nil },
				"a candidate without a writer": func(call *LeaseOperationCall) {
					candidate := *call.candidate
					candidate.writer = nil
					call.candidate = &candidate
				},
				"a writer without a state": func(call *LeaseOperationCall) {
					candidate, writer := *call.candidate, *call.candidate.writer
					writer.state = nil
					candidate.writer = &writer
					call.candidate = &candidate
				},
				"no operation": func(call *LeaseOperationCall) { call.Operation = nil },
				"no context":   func(call *LeaseOperationCall) { call.Context = nil },
				"no headers":   func(call *LeaseOperationCall) { call.Headers = nil },
			} {
				changed := call
				change(&changed)
				var admission *RegistrationAdmission
				var err error
				require.NotPanics(t, func() { admission, err = ingress.AdmissionFor(changed, token) }, label)
				require.Nil(t, admission, label)
				require.True(t, err == ErrRegistrationIngress, "%s: the bare error of the entry check, got %v", label, err)
				refused++
			}
			admission, err := ingress.AdmissionFor(call, token)
			if err != nil {
				return nil, err
			}
			admitted = admission != nil
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: call.Input.GasProvided}, nil
		}}}
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 6, refused)
	require.True(t, admitted, "control: the unchanged call gives the admission")
}
