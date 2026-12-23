package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The independently supplied assessment material can fail because this
// node cannot serve its authenticated read. The owner must not turn that
// local fault into a deterministic enrollment denial.
func TestY09R59D01AssessmentSourceKeepsLocalReadCause(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "accepted control")

	root, journal := qualSP224State(t, w.store)
	reads := w.source.reads
	cause := errors.New("assessment material read unavailable")
	w.source.err = vm.DRWALocalRecordFault("D01 assessment material", cause)
	err := w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof)
	require.Equal(t, reads+1, w.source.reads, "the independent material source was reached")
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestY09R59D01AssessmentSourceKeepsPendingCause(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	proof := w.admit(t, body.statement)
	require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof), "accepted control")

	root, journal := qualSP224State(t, w.store)
	reads := w.source.reads
	cause := errors.New("assessment material not yet available")
	w.source.err = vm.DRWAWorkPending(cause)
	err := w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof)
	require.Equal(t, reads+1, w.source.reads, "the independent material source was reached")
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
