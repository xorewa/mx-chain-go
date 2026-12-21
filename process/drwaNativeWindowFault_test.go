package process

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDRWANativeWindowFaultErrorNamesEveryCoordinate(t *testing.T) {
	t.Parallel()

	capture := errors.New("capture refused")
	fault := &DRWANativeWindowFault{
		Operation:   "pin ProofsUnit",
		SelfShard:   1,
		HeaderShard: 4294967295,
		Epoch:       7,
		Round:       1234,
		Nonce:       1200,
		Err:         capture,
	}

	require.Equal(t,
		"pin ProofsUnit (self shard 1, header shard 4294967295, epoch 7, round 1234, nonce 1200): capture refused",
		fault.Error())

	other := *fault
	other.Nonce = 1201
	require.NotEqual(t, fault.Error(), other.Error(), "every coordinate must reach the message")
}

func TestDRWANativeWindowFaultUnwrapKeepsTheCaptureErrorUnchanged(t *testing.T) {
	t.Parallel()

	capture := errors.New("capture refused")
	fault := &DRWANativeWindowFault{Operation: "advance settled window", Err: capture}

	require.Same(t, capture, fault.Unwrap())
	require.ErrorIs(t, fault, capture)

	wrapped := fmt.Errorf("commit block: %w", fault)
	var found *DRWANativeWindowFault
	require.True(t, errors.As(wrapped, &found))
	require.Same(t, fault, found)
	require.ErrorIs(t, wrapped, capture)

	unrelated := &DRWANativeWindowFault{Operation: "advance settled window", Err: errors.New("capture refused")}
	require.False(t, errors.Is(unrelated, capture), "errors.Is must match the wrapped value, not its text")

	nilErr := &DRWANativeWindowFault{Operation: "pin ExecutionResultsUnit"}
	require.Nil(t, nilErr.Unwrap())
	require.Contains(t, nilErr.Error(), ": <nil>")
}
