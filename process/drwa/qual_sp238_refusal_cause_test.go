package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// Found by the mutation self-audit (block 1, M1): each entry point of the
// registration ingress refuses through one helper - with no cause it returns
// its own error value, with a cause it returns that error JOINED with the
// cause. Negating the helper's condition survived every test: no test
// asserted that the cause of a refusal is in the returned error, nor that a
// refusal without a cause is the bare error. No product code reads the cause
// (the system VM answers a refusal with a fixed message; a lease operation's
// error becomes a denial) - it is what a caller, a log or a test can tell a
// refusal's reason by. Asserted here for each of the five entry points of the
// ingress; the programme authority installation's is asserted in its own
// fault test.
func TestQualSP238ARefusalCarriesItsCauseAndNothingElse(t *testing.T) {
	bare := func(label string, err error) {
		t.Helper()
		require.True(t, err == ErrRegistrationIngress, "%s: a refusal without a cause is the ingress's own error value, got %v", label, err)
	}
	caused := func(label string, err, cause error) {
		t.Helper()
		require.ErrorIs(t, err, ErrRegistrationIngress, label)
		require.ErrorIs(t, err, cause, "%s: the cause is in the chain", label)
		require.False(t, err == ErrRegistrationIngress, label)
	}
	lease := func(r *sp238Registration) *registrationNativeLease {
		context, err := r.w.candidate.native.headers.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
		return &registrationNativeLease{candidate: r.w.candidate, binding: r.w.candidate.native, operation: &rollbackOperation{}, context: context}
	}
	noManager := func(_ *sp238Registration, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, []byte(reservedManagerKey), nil)
	}
	input := func(function string, arguments ...[]byte) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Repeat([]byte{1}, 32), CallValue: big.NewInt(0),
			CallType: vmData.DirectCall, GasProvided: 60000000, Arguments: arguments}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: function}
	}

	// The registration's request.
	r := sp238RegistrationNew(t, 1000, noManager)
	ingress := r.install()
	_, err := ingress.request(nil, input(vm.DRWARegistrationFunction, []byte("a"), []byte("b"), []byte("c")))
	bare("request without a lease", err)
	_, err = ingress.request(lease(r), input(vm.DRWARegistrationFunction, []byte("a"), []byte("b")))
	bare("request with two arguments", err)
	_, err = ingress.request(lease(r), input(vm.DRWARegistrationFunction, []byte("a"), []byte("b"), []byte("c")))
	caused("request on a state without the reserved manager", err, ErrReservedManager)

	// The intent's retention.
	r = sp238IntentNew(t, 0, noManager)
	ingress = r.install()
	_, err = ingress.intent(nil, input(vm.DRWABootstrapIntentFunction, []byte("a"), []byte("b")))
	bare("intent without a lease", err)
	_, err = ingress.intent(lease(r), input(vm.DRWABootstrapIntentFunction, []byte("a")))
	bare("intent with one argument", err)
	_, err = ingress.intent(lease(r), input(vm.DRWABootstrapIntentFunction, []byte("a"), []byte("b")))
	caused("intent on a state without the reserved manager", err, ErrReservedManager)

	// The admission of a registered token.
	_, err = ingress.AdmissionFor(LeaseOperationCall{}, []byte("TOKEN-abcdef"))
	bare("admission outside a lease operation", err)
	l := lease(r)
	call := LeaseOperationCall{Input: input(vm.DRWAActivationFunction, []byte("TOKEN-abcdef")), Operation: l.operation, Context: l.context,
		Accounts: r.w.candidate.writer.state.accounts, Boundary: r.w.candidate.writer.boundary, Headers: r.w.candidate.native.headers, candidate: r.w.candidate}
	_, err = ingress.AdmissionFor(call, []byte("TOKEN-abcdef"))
	caused("admission on a state without the reserved manager", err, ErrReservedManager)

	// The withdrawal and the cancellation: the operation the lease runs,
	// with its error captured as the lease receives it.
	var captured error
	capture := func(operation LeaseOperation) LeaseOperation {
		return func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			output, opErr := operation(call)
			captured = opErr
			return output, opErr
		}
	}
	w := sp238WithdrawalWith(t, nil, func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i[:31], v} })
	w.arm(3000000)
	w.w.candidate.operations.run[AdmissionWithdrawalFunctionName] = capture(w.w.candidate.operations.run[AdmissionWithdrawalFunctionName])
	code, runErr := w.run()
	require.NoError(t, runErr)
	require.Equal(t, vmcommon.UserError, code)
	bare("withdrawal with an issuer that is no address", captured)
	w = sp238WithdrawalWith(t, nil, func(o, p, i, v []byte) [][]byte { return [][]byte{nil, p, i, v} })
	w.arm(3000000)
	w.w.candidate.operations.run[AdmissionWithdrawalFunctionName] = capture(w.w.candidate.operations.run[AdmissionWithdrawalFunctionName])
	captured = nil
	_, runErr = w.run()
	require.NoError(t, runErr)
	caused("withdrawal with no owner", captured, errScopedAdmission)

	c := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
		sp238Reintent(t, w.sp238Registration, accounts, func(intent [][]byte) { intent[10] = []byte("decision") })
	})
	c.armCancellation(3000000)
	c.w.candidate.operations.run[IntentCancellationFunctionName] = capture(c.w.candidate.operations.run[IntentCancellationFunctionName])
	captured = nil
	_, runErr = c.run()
	require.NoError(t, runErr)
	// The cause here is the decoder's own error, not one of this package's
	// values: asserted as "joined with exactly one cause".
	require.ErrorIs(t, captured, ErrRegistrationIngress)
	joined, isJoined := captured.(interface{ Unwrap() []error })
	require.True(t, isJoined, "cancellation of an intent without a readable decision: %v", captured)
	require.Len(t, joined.Unwrap(), 2)
	require.True(t, joined.Unwrap()[0] == ErrRegistrationIngress)
	require.Error(t, joined.Unwrap()[1])
	c = sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), w.ctx.intentID...), nil)
	})
	c.armCancellation(3000000)
	c.w.candidate.operations.run[IntentCancellationFunctionName] = capture(c.w.candidate.operations.run[IntentCancellationFunctionName])
	captured = nil
	_, runErr = c.run()
	require.NoError(t, runErr)
	caused("cancellation of an intent the node does not hold", captured, errInvalidRegistrationRecord)
	// Called with nothing of a lease: no cause.
	cancellation, err := c.w.candidate.ingress.IntentCancellationOperation(3000000, 100)
	require.NoError(t, err)
	_, err = cancellation(LeaseOperationCall{})
	bare("cancellation outside a lease operation", err)
	withdrawal, err := c.w.candidate.ingress.WithdrawalOperation(3000000, 100)
	require.NoError(t, err)
	_, err = withdrawal(LeaseOperationCall{})
	bare("withdrawal outside a lease operation", err)
}
