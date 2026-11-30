package drwa

import "bytes"

// enrolmentMandate is the ENROLL mandate of the enrolment operation: the
// enrolment of a programme's two authority sets is admitted when the
// operation's authenticated caller is the owner address inside the scope.
//
// Owner decision 96 ("the authority-role policy: A"): address-derived, for
// initial synthetic qualification only - EXPERIMENTAL, not the D01
// constitution. Owner decision 98: "(a) Genesis-committed appointment." - the
// appointment itself must be the one genesis committed for that owner and
// programme, which the writer checks, not this mandate. The two possession
// proofs are the writer's as well.
//
// caller MUST be the sender of the authenticated original of the lease the
// operation runs in; the operation's ingress supplies it and hands the
// writer evidence(), so the evidence is never a public argument. A contract
// address is refused (owner decision 79, answer 4, initial synthetic
// qualification only).
type enrolmentMandate struct {
	scope, caller []byte
}

func newEnrolmentMandate(records *scopedAdmissionRecords, caller, programme []byte) (*enrolmentMandate, error) {
	if records == nil || records.codec == nil {
		return nil, errScopedAdmission
	}
	scope, err := records.scope(caller, programme)
	if err != nil {
		return nil, err
	}
	if err = initialQualificationCaller(caller); err != nil {
		return nil, err
	}
	return &enrolmentMandate{scope: scope, caller: bytes.Clone(caller)}, nil
}

// evidence is what the ingress hands the writer for the two sets: the
// authenticated caller, once for each.
func (m *enrolmentMandate) evidence() [][]byte {
	return [][]byte{bytes.Clone(m.caller), bytes.Clone(m.caller)}
}

func (m *enrolmentMandate) IsInterfaceNil() bool { return m == nil }

// Verify admits exactly: the purpose ENROLL, no predecessor, a version
// identity, the scope formed from the authenticated caller and the call's
// programme, and the evidence the ingress supplied for that caller.
func (m *enrolmentMandate) Verify(purpose string, scope, predecessor, digest, evidence []byte) error {
	if m == nil || purpose != "ENROLL" || len(predecessor) != 0 || len(digest) == 0 ||
		!bytes.Equal(scope, m.scope) || !bytes.Equal(evidence, m.caller) {
		return errScopedAdmission
	}
	return nil
}
