package drwa

import (
	"errors"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// An ordinary two-store presentation fixture checks the accepted output
// sequence independently of its account state. The middle operation is
// canceled by the test's ordinary application, not a native DRWA route.
func TestQualR38SP221OrdinaryOutputSequence(t *testing.T) {
	left, right := qualContainmentStore(t), qualContainmentStore(t)
	owner, err := NewRollbackContainment(left, right)
	require.NoError(t, err)

	output := func(label string, remaining uint64, refund int64) *vmcommon.VMOutput {
		return &vmcommon.VMOutput{
			ReturnCode: vmcommon.Ok, ReturnData: [][]byte{[]byte(label)},
			GasRemaining: remaining, GasRefund: big.NewInt(refund),
			Logs: []*vmcommon.LogEntry{
				{Identifier: []byte("ordinary-presentation"), Address: []byte("fixture-left"), Topics: [][]byte{[]byte(label)}},
				{Identifier: []byte("ordinary-complete"), Address: []byte("fixture-right"), Topics: [][]byte{[]byte(label)}},
			},
		}
	}
	// Synthetic balances, gas and presentation outputs are only fixture
	// values. The expected outputs are independently reconstructed below.
	stage := func(l, r int64, label string, remaining uint64, refund int64, failure error) error {
		return owner.Execute(func() (*vmcommon.VMOutput, error) {
			require.NoError(t, qualContainmentBalance(left, l))
			require.NoError(t, qualContainmentBalance(right, r))
			return output(label, remaining, refund), failure
		})
	}
	require.NoError(t, stage(96, 104, "first", 11, 2, nil))
	firstLeft, err := left.RootHash()
	require.NoError(t, err)
	firstRight, err := right.RootHash()
	require.NoError(t, err)
	firstJournals := []int{left.JournalLen(), right.JournalLen()}

	canceled := errors.New("ordinary presentation canceled")
	require.ErrorIs(t, stage(93, 107, "canceled", 8, 1, canceled), canceled)
	qualAssertContainmentBalance(t, left, 96)
	qualAssertContainmentBalance(t, right, 104)
	gotLeft, err := left.RootHash()
	require.NoError(t, err)
	gotRight, err := right.RootHash()
	require.NoError(t, err)
	require.Equal(t, firstLeft, gotLeft)
	require.Equal(t, firstRight, gotRight)
	require.Equal(t, firstJournals, []int{left.JournalLen(), right.JournalLen()})
	require.Zero(t, left.commits)
	require.Zero(t, right.commits)

	require.NoError(t, stage(91, 109, "last", 7, 3, nil))
	roots, observations, err := owner.Commit()
	require.NoError(t, err)
	require.Equal(t, []*vmcommon.VMOutput{output("first", 11, 2), output("last", 7, 3)}, observations)
	require.Len(t, roots, 2)
	qualAssertContainmentBalance(t, left, 91)
	qualAssertContainmentBalance(t, right, 109)
	for i, store := range []*qualNativeStore{left, right} {
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, roots[i], root)
		require.Zero(t, store.JournalLen())
		require.Equal(t, 1, store.commits)
	}
}
