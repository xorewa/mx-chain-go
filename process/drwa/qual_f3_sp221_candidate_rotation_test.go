package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary fixture balances and labelled VM outputs exercise the owner
// lifecycle independently of any native transaction route. Replacing a
// healthy uncommitted candidate must restore both account stores and publish
// none of its outputs; only the fresh, committed candidate may return output.
func TestQualF3SP221HealthyCandidateReplacement(t *testing.T) {
	left, right := qualContainmentStore(t), qualContainmentStore(t)
	rootLeft, err := left.RootHash()
	require.NoError(t, err)
	rootRight, err := right.RootHash()
	require.NoError(t, err)

	original, err := NewRollbackContainment(left, right)
	require.NoError(t, err)
	require.NoError(t, original.Execute(func() (*vmcommon.VMOutput, error) {
		require.NoError(t, qualContainmentBalance(left, 90))
		require.NoError(t, qualContainmentBalance(right, 110))
		return &vmcommon.VMOutput{ReturnData: [][]byte{[]byte("uncommitted display")}}, nil
	}))
	qualAssertContainmentBalance(t, left, 90)
	qualAssertContainmentBalance(t, right, 110)
	require.NoError(t, original.Abort())

	for _, store := range []*qualNativeStore{left, right} {
		qualAssertContainmentBalance(t, store, 100)
		require.Zero(t, store.JournalLen())
		require.Zero(t, store.commits)
	}
	restoredLeft, err := left.RootHash()
	require.NoError(t, err)
	restoredRight, err := right.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootLeft, restoredLeft)
	require.Equal(t, rootRight, restoredRight)
	roots, outputs, err := original.Commit()
	require.ErrorIs(t, err, ErrExecutionClosed)
	require.Nil(t, roots)
	require.Nil(t, outputs)

	next, err := NewRollbackContainment(left, right)
	require.NoError(t, err)
	want := &vmcommon.VMOutput{ReturnData: [][]byte{[]byte("committed display")}}
	require.NoError(t, next.Execute(func() (*vmcommon.VMOutput, error) {
		require.NoError(t, qualContainmentBalance(left, 80))
		require.NoError(t, qualContainmentBalance(right, 120))
		return want, nil
	}))
	roots, outputs, err = next.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 2)
	require.Equal(t, []*vmcommon.VMOutput{want}, outputs)
	qualAssertContainmentBalance(t, left, 80)
	qualAssertContainmentBalance(t, right, 120)
	require.Zero(t, left.JournalLen())
	require.Zero(t, right.JournalLen())
	actualLeft, err := left.RootHash()
	require.NoError(t, err)
	actualRight, err := right.RootHash()
	require.NoError(t, err)
	require.Equal(t, actualLeft, roots[0])
	require.Equal(t, actualRight, roots[1])
}
