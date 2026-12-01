package vm

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualF2PublicErrorPreservesInternalClass(t *testing.T) {
	cause := errors.New("synthetic internal error")
	original := fmt.Errorf("%w: %w", ErrDRWAExecution, cause)
	refusal := NewDRWAPublicError("DRWA system operation refused", original)
	require.EqualError(t, refusal, "DRWA system operation refused")
	require.ErrorIs(t, refusal, cause)
	require.ErrorIs(t, refusal, ErrDRWAExecution)
	require.Same(t, original, errors.Unwrap(refusal))
	require.Same(t, original, DRWAOriginalError(refusal))
	require.Same(t, original, DRWAOriginalError(NewDRWAPublicError("DRWA account deletion refused", refusal)))
	require.Same(t, original, DRWAOriginalError(original))
	require.NoError(t, DRWAOriginalError(nil))
}
