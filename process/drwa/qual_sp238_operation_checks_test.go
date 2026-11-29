package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238Captured runs the withdrawal or cancellation world's transaction with
// the operation's own error captured as the lease receives it.
func sp238Captured(t *testing.T, w *sp238Withdrawal, name string) (vmcommon.ReturnCode, error) {
	t.Helper()
	var captured error
	operation := w.w.candidate.operations.run[name]
	w.w.candidate.operations.run[name] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		var output *vmcommon.VMOutput
		require.NotPanics(t, func() { output, captured = operation(call) })
		return output, captured
	}
	code, err := w.run()
	require.NoError(t, err)
	return code, captured
}

// Found by the mutation self-audit (block 1, M2): single checks of the
// withdrawal and of the unused-intent cancellation whose removal changed no
// test's outcome, because the authority verification further on refused the
// same call. Each is asserted as refused AT ITS OWN CHECK - the ingress's
// bare error, where a later refusal carries a cause - through the processor,
// with the operation's error captured as the lease receives it. A decision
// record whose expiry is not eight bytes is refused and never read as a
// number.
func TestQualSP238WithdrawalAndCancellationRefuseAtTheirOwnChecks(t *testing.T) {
	bare := func(label string, code vmcommon.ReturnCode, err error) {
		t.Helper()
		require.Equal(t, vmcommon.UserError, code, label)
		require.True(t, err == ErrRegistrationIngress, "%s: the bare error of that check, got %v", label, err)
	}
	// The control of each world.
	control := sp238WithdrawalNew(t, 0, nil, nil)
	control.arm(3000000)
	code, err := sp238Captured(t, control, AdmissionWithdrawalFunctionName)
	require.Equal(t, vmcommon.Ok, code)
	require.NoError(t, err)

	// Withdrawal: the decision record this node holds under the call's own
	// key is not that decision (planted: no product writer of decisions exists).
	decisionKey := func(w *sp238Withdrawal) []byte { return append([]byte(scopedAdmissionPrefix+"decision@"), w.id...) }
	for label, change := range map[string]func(w *sp238Withdrawal, fields [][]byte){
		"a record of another scope": func(_ *sp238Withdrawal, f [][]byte) {
			f[0] = qualRecordFrame([]byte("d"), bytes.Repeat([]byte{1}, 32), []byte("p"))
		},
		"a record of another issuer":  func(_ *sp238Withdrawal, f [][]byte) { f[1] = bytes.Repeat([]byte{7}, 32) },
		"a record of another version": func(_ *sp238Withdrawal, f [][]byte) { f[2] = []byte("decision-2") },
		"an expiry of seven bytes":    func(_ *sp238Withdrawal, f [][]byte) { f[5] = f[5][:7] },
		"an expiry of nine bytes":     func(_ *sp238Withdrawal, f [][]byte) { f[5] = append(bytes.Clone(f[5]), 0) },
		"no expiry":                   func(_ *sp238Withdrawal, f [][]byte) { f[5] = nil },
	} {
		w := sp238WithdrawalNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			fields := qualA38Split(w.decision)
			change(w, fields)
			sp238Put(t, accounts, decisionKey(w), qualRecordFrame(fields...))
		})
		w.arm(3000000)
		code, err = sp238Captured(t, w, AdmissionWithdrawalFunctionName)
		bare(label, code, err)
		require.Empty(t, w.withdrawn(), label)
	}
	w := sp238WithdrawalNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) { sp238Put(t, accounts, decisionKey(w), nil) })
	w.arm(3000000)
	code, err = sp238Captured(t, w, AdmissionWithdrawalFunctionName)
	bare("a decision this node does not hold", code, err)

	// Cancellation.
	open := sp238CancellationNew(t, 0, nil, nil)
	open.armCancellation(3000000)
	code, err = sp238Captured(t, open, IntentCancellationFunctionName)
	require.Equal(t, vmcommon.Ok, code)
	require.NoError(t, err)
	for _, status := range []string{"CONSUMED", "CANCELLED"} {
		c := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			var token []byte
			if status == "CONSUMED" {
				token = []byte("TOKEN-abcdef")
			}
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), w.ctx.intentID...), qualRecordFrame(w.ctx.intentBody, []byte(status), token))
		})
		c.armCancellation(3000000)
		before := c.stored()
		code, err = sp238Captured(t, c, IntentCancellationFunctionName)
		bare("an intent that is "+status, code, err)
		require.Equal(t, before, c.stored(), status)
	}
	other := sp238CancellationNew(t, 0, nil, nil)
	other.armCancellation(3000000)
	other.domain = "another-domain"
	before := other.stored()
	code, err = sp238Captured(t, other, IntentCancellationFunctionName)
	bare("an intent of another network than the node's", code, err)
	require.Equal(t, before, other.stored())
}

// The verifier's construction and its first check, and the ingress's host
// setter (same finding): each condition refuses alone.
func TestQualSP238VerifierConstructionAndHostSetterRefuseEachConditionAlone(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	headers := r.w.candidate.native.headers
	admissions, approvals, err := ingress.recordsOver(r.w.candidate.writer, headers, []byte(sp238Domain))
	require.NoError(t, err)
	manager := ReservedManagerAddress()
	roles := registrationRoles{ingress.args.AdmissionRole, ingress.args.IndependentRole}
	call := registrationCall{caller: bytes.Repeat([]byte{1}, 32), creation: r.creation, manager: manager, profile: []byte("profile")}
	supports := func([]byte) bool { return true }
	capacity := func() (uint64, uint64, error) { return 0, 8, nil }
	verifier, err := newRegistrationCallVerifier(approvals, admissions, headers, roles, call, supports, capacity)
	require.NoError(t, err, "control")
	require.NotNil(t, verifier)

	noSource, noCodec := *approvals, *approvals
	noSource.source, noCodec.codec = nil, nil
	foreign := *admissions
	foreignCodec := *admissions.codec
	foreign.codec = &foreignCodec
	for label, build := range map[string]func() (*registrationCallVerifier, error){
		"no approvals": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(nil, admissions, headers, roles, call, supports, capacity)
		},
		"approvals without a source": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(&noSource, admissions, headers, roles, call, supports, capacity)
		},
		"approvals without a codec": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(&noCodec, admissions, headers, roles, call, supports, capacity)
		},
		"no admissions": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, nil, headers, roles, call, supports, capacity)
		},
		"admissions over another codec": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, &foreign, headers, roles, call, supports, capacity)
		},
		"no time source": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, admissions, nil, roles, call, supports, capacity)
		},
		"no admission role": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, admissions, headers, registrationRoles{nil, roles.independent}, call, supports, capacity)
		},
		"no independent role": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, admissions, headers, registrationRoles{roles.admission, nil}, call, supports, capacity)
		},
		"one role for both": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, admissions, headers, registrationRoles{roles.admission, roles.admission}, call, supports, capacity)
		},
		"no support predicate": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, admissions, headers, roles, call, nil, capacity)
		},
		"no capacity reader": func() (*registrationCallVerifier, error) {
			return newRegistrationCallVerifier(approvals, admissions, headers, roles, call, supports, nil)
		},
	} {
		var built *registrationCallVerifier
		var buildErr error
		require.NotPanics(t, func() { built, buildErr = build() }, label)
		require.Error(t, buildErr, label)
		require.Nil(t, built, label)
	}
	// An empty proof is this verifier's own refusal, for every purpose.
	require.True(t, verifier.VerifyRegistration(registrationPurposeAdmission, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, qualA38Hash(r.creation), nil, 1000, 1) ==
		errInvalidRegistrationRecord)
	require.True(t, (*registrationCallVerifier)(nil).VerifyRegistration(registrationPurposeAdmission, nil, nil, nil, nil, []byte("p"), 1000, 1) ==
		errInvalidRegistrationRecord)

	// The convergence host is installed once, and never as nothing.
	fresh := sp238RegistrationNew(t, 1000, nil).install()
	require.ErrorIs(t, fresh.SetConvergenceHost(nil), ErrRegistrationIngress)
	require.Nil(t, fresh.convergence, "no host was taken")
	require.ErrorIs(t, (*RegistrationIngress)(nil).SetConvergenceHost(nil), ErrRegistrationIngress)
}
