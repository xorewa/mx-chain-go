package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// O250 synthetic reader contract only. The root snapshots are detached
// observations, not a roster, an authority appointment or OPEN admission.
func TestQualPre10SP256RootReaderFreshDetachedObservation(t *testing.T) {
	token, ceb := []byte("token"), []byte("current-ceb")
	reader := &qualF3RootReader{snapshot: qualF3RootSnapshot()}
	check, err := NewRootOpenFenceCheck(reader)
	require.NoError(t, err)
	require.NoError(t, check.VerifyNoBlockingRootFence(token, 7, ceb))

	// The owning reader gets a detached request, not the caller's bytes.
	reader.token[0] = 'x'
	reader.ceb[0] = 'x'
	require.Equal(t, []byte("token"), token)
	require.Equal(t, []byte("current-ceb"), ceb)
	require.Equal(t, qualF3RootSnapshot(), reader.snapshot)

	// A subsequent observation must be resolved again, even after a prior
	// clear read. An unavailable owner cannot reuse the earlier observation.
	cause := errors.New("synthetic current observation unavailable")
	reader.err = cause
	require.ErrorIs(t, check.VerifyNoBlockingRootFence(token, 7, ceb), cause)
	require.Equal(t, 2, reader.reads)

	// The same complete verified lineage set is order independent.
	reader.err = nil
	reader.snapshot = qualF3RootSnapshot()
	reader.snapshot.Reads[0], reader.snapshot.Reads[2] = reader.snapshot.Reads[2], reader.snapshot.Reads[0]
	reader.snapshot.Required[0], reader.snapshot.Required[1] = reader.snapshot.Required[1], reader.snapshot.Required[0]
	expected := qualF3RootSnapshot()
	expected.Reads[0], expected.Reads[2] = expected.Reads[2], expected.Reads[0]
	expected.Required[0], expected.Required[1] = expected.Required[1], expected.Required[0]
	require.NoError(t, check.VerifyNoBlockingRootFence(token, 7, ceb))
	require.Equal(t, 3, reader.reads)
	require.Equal(t, expected, reader.snapshot)
}
