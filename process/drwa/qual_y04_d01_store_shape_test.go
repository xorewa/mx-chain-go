package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type qualY04MissingTrieCause interface {
	error
	GetKey() []byte
	GetIdentifier() string
}

func qualY04AssertD01LocalHistoryCause(t *testing.T, err error) qualY04MissingTrieCause {
	t.Helper()
	require.ErrorIs(t, err, errD01Enrollment)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	var cause qualY04MissingTrieCause
	require.ErrorAs(t, err, &cause)
	require.True(t, core.IsGetNodeFromDBError(cause))
	require.NotEmpty(t, cause.GetKey())
	return cause
}

func TestY04MalformedD01EnrollmentRemainsDeterministic(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	root, journal := qualSP224State(t, w.store)
	request.EnrollmentHash = []byte{1}
	err := s.checkRetainedCurrentization(w.ctx, request)
	require.ErrorIs(t, err, errD01Enrollment)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
