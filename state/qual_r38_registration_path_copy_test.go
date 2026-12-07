package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The local copier has ordinary byte ownership and size semantics; these
// are opaque byte spans, not registration proof or authoritative data.
func TestQualR38RegistrationPathCopy(t *testing.T) {
	original := [][]byte{[]byte("first span"), []byte("second span")}
	bound := len(original[0]) + len(original[1])
	remaining := bound
	out, err := copyRegistrationApplicationPath(original, &remaining)
	require.NoError(t, err)
	require.Equal(t, original, out)
	require.Zero(t, remaining)

	// Copy isolation is a normal caller ownership property.
	out[0][0] = 'F'
	require.Equal(t, []byte("first span"), original[0])
	original[1][0] = 'S'
	require.Equal(t, []byte("second span"), out[1])

	remaining = bound
	out, err = copyRegistrationApplicationPath(nil, &remaining)
	require.ErrorIs(t, err, errRegistrationApplicationPaths)
	require.Nil(t, out)
	require.Equal(t, bound, remaining)

	remaining = bound - 1
	out, err = copyRegistrationApplicationPath(original, &remaining)
	require.ErrorIs(t, err, errRegistrationApplicationPaths)
	require.Nil(t, out)
}
