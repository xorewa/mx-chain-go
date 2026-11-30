package drwa

import (
	"bytes"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// Contract section 6 (Claude A's list from the CI-form coverage of round 5b,
// a93eb0a226), measured on Lane E's DEFECTS 67 head e80fd4ba99:
//   - *scopedAdmissionRecords.admissionPurposeHead 6/7: the uncovered return
//     is L745-747, the head's reader refusing a scope whose pointer key cannot
//     be framed;
//   - *scopedAdmissionRecords.admitUnderPurposeHeadOwned 7/8: the uncovered
//     return is L761-763, a decision the write itself refuses inside the
//     journal operation.
// On the admission's own world (Lane E's sp238Admission), inside the
// operation's call.

// sp238CICovAdmissionCall runs the admission transaction with inside, given the
// operation's call and its records, before the operation itself; inside
// returns whether the operation is still to run.
func sp238CICovAdmissionCall(t *testing.T, a *sp238Admission, inside func(call LeaseOperationCall, records *scopedAdmissionRecords) (bool, error)) (vmcommon.ReturnCode, error) {
	a.arm(3000000)
	run := a.w.candidate.operations.run[AdmissionDecisionFunctionName]
	a.w.candidate.operations.run[AdmissionDecisionFunctionName] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		g := a.w.candidate.ingress
		records, err := newScopedAdmissionRecords(call.Accounts, call.Boundary, g.args.Marshaller, g.args.Hasher, []byte(sp238Domain),
			scopedAdmissionLimits{recordBytes: g.args.RecordBytes, records: g.args.Limits.Records, retainedBytes: g.args.Limits.RetainedBytes,
				newRecordsPerEpoch: g.args.Limits.NewRecordsPerEpoch}, registrationNoMandate{}, call.Headers)
		require.NoError(t, err)
		proceed, err := inside(call, records)
		if !proceed {
			return nil, err
		}
		return run(call)
	}
	return a.run()
}

func TestQualCICovTheAdmissionPurposeHeadRefusesAScopeItCannotKey(t *testing.T) {
	a := sp238AdmissionNew(t, sp238AdmissionOptions{})
	checked := false
	code, err := sp238CICovAdmissionCall(t, a, func(call LeaseOperationCall, records *scopedAdmissionRecords) (bool, error) {
		head := records.admissionPurposeHead()
		account, err := records.codec.state.systemAccount()
		require.NoError(t, err)

		// Control: the world's scope, its current admission head read.
		current, err := head.read(account, a.scope)
		require.NoError(t, err)
		require.Equal(t, a.outerAdmission(), current, "control: the scope's REGISTER_TOKEN_ADMISSION head")

		// A scope too long for the pointer key's frame: refused, nothing read.
		long := bytes.Repeat([]byte{1}, int(records.codec.maxBytes))
		_, keyErr := head.key(long)
		require.Error(t, keyErr, "the pointer key cannot be framed")
		current, err = head.read(account, long)
		require.ErrorIs(t, err, keyErr)
		require.Nil(t, current)

		// MEASURED: within an admission (prepareAdmit), the head is read only
		// after the decision's identifier is framed (decisionID, L801), whose
		// frame holds the scope and longer fields than the pointer key's
		// (DECISION prefix, issuer, version against SCOPE prefix and purpose).
		// For every scope length the identifier frames, the key frames too, so
		// in an admission L745-747 is not reached.
		d := scopedAdmissionDecision{owner: a.ctx.scopeOwner, program: a.ctx.programme, issuer: a.ctx.issuer, version: a.version,
			commitment: a.commitment, authority: a.outerAdmission(), validUntil: HeaderMilliseconds(a.validUntil)}
		framed, refusedKeys := 0, 0
		for n := 0; n <= int(records.codec.maxBytes); n++ {
			scope := bytes.Repeat([]byte{1}, n)
			if _, idErr := records.decisionID(scope, d); idErr != nil {
				continue
			}
			framed++
			if _, kErr := head.key(scope); kErr != nil {
				refusedKeys++
			}
		}
		t.Logf("CICOV admissionPurposeHead: maxBytes=%d scope lengths the identifier frames=%d of which the key refuses=%d",
			records.codec.maxBytes, framed, refusedKeys)
		require.Positive(t, framed)
		require.Zero(t, refusedKeys, "the key frames every scope the identifier frames")
		checked = true
		return true, nil
	})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the admission itself, after the direct checks")
	require.True(t, checked)
}

// The write refuses what its read-only form refuses. The ingress presents a
// decision to the write only after checkAdmitUnderPurposeHead accepted it
// (registrationAdmissionDecisionIngress.go L123-128), so the transaction never
// reaches L761-763; called here directly with the lease's journal operation,
// the refusal comes back, nothing is written, and the journal operation keeps
// the failure: the transaction ends in the fatal class.
func TestQualCICovTheAdmissionWriteRefusesInsideTheJournal(t *testing.T) {
	for label, change := range map[string]func(d *scopedAdmissionDecision, evidence *[]byte){
		"no evidence":                  func(_ *scopedAdmissionDecision, evidence *[]byte) { *evidence = nil },
		"a decision no longer valid":   func(d *scopedAdmissionDecision, _ *[]byte) { d.validUntil = 0 },
		"a version of no length":       func(d *scopedAdmissionDecision, _ *[]byte) { d.version = nil },
		"an authority of wrong length": func(d *scopedAdmissionDecision, _ *[]byte) { d.authority = d.authority[:5] },
	} {
		a := sp238AdmissionNew(t, sp238AdmissionOptions{})
		budget := a.budget()
		var writeErr error
		var failure error
		code, err := sp238CICovAdmissionCall(t, a, func(call LeaseOperationCall, records *scopedAdmissionRecords) (bool, error) {
			d := scopedAdmissionDecision{owner: a.ctx.scopeOwner, program: a.ctx.programme, issuer: a.ctx.issuer, version: a.version,
				commitment: a.commitment, authority: a.outerAdmission(), validUntil: HeaderMilliseconds(a.validUntil)}
			evidence := []byte("evidence")
			// Control: these records carry no mandate (registrationNoMandate),
			// so the unchanged decision passes every check of the decision
			// itself and is refused only at the mandate, last
			// (ErrRegistrationIngress); each change is refused before it, by
			// the decision's own checks (errScopedAdmission).
			require.ErrorIs(t, records.checkAdmitUnderPurposeHead(call.Context, d, evidence), ErrRegistrationIngress, label)
			change(&d, &evidence)
			require.ErrorIs(t, records.checkAdmitUnderPurposeHead(call.Context, d, evidence), errScopedAdmission, "%s: the read-only form refuses it", label)
			writeErr = records.admitUnderPurposeHeadOwned(call.Operation, call.Context, d, evidence)
			failure = call.Operation.failure
			return false, writeErr
		})
		t.Logf("CICOV admitUnderPurposeHeadOwned %s: write=%v operation failure=%v code=%v err=%v", label, writeErr, failure, code, err)
		require.ErrorIs(t, writeErr, errScopedAdmission, label)
		require.ErrorIs(t, failure, writeErr, "%s: the journal operation keeps the refusal", label)
		require.True(t, errors.Is(err, vm.ErrDRWAExecution), "%s: the fatal class", label)
		require.Empty(t, a.decision(), "%s: no decision written", label)
		require.Equal(t, budget, a.budget(), "%s: nothing retained", label)
	}
}
