package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Local native user/peer stores: the attached containment cannot become a
// competing persister. The outer native commit is the intact control.
// This checks the existing containment interface, not installed scheduling.
func TestQualBaseSP221NativePersistenceOwnerExclusive(t *testing.T) {
	user := qualContainmentStore(t)
	args, _ := qualContainmentArgs(t)
	args.AccountFactory = factory.NewPeerAccountCreator()
	peer, err := state.NewPeerAccountsDB(args)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, peer.Close()) })
	addr := bytes.Repeat([]byte{0x45}, 96)
	p, err := peer.LoadAccount(addr)
	require.NoError(t, err)
	require.NoError(t, peer.SaveAccount(p))
	_, err = peer.Commit()
	require.NoError(t, err)
	owner, err := newNativeRollbackContainment(user, peer)
	require.NoError(t, err)
	observed := &vmcommon.VMOutput{GasRemaining: 23}
	require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
		require.NoError(t, qualContainmentBalance(user, 91))
		account, e := peer.LoadAccount(addr)
		require.NoError(t, e)
		account.(state.PeerAccountHandler).AddToAccumulatedFees(big.NewInt(7))
		require.NoError(t, peer.SaveAccount(account))
		return observed, nil
	}))
	stores := []state.AccountsAdapter{user, peer}
	snapshot := func() ([][]byte, []int) {
		t.Helper()
		var roots [][]byte
		var journals []int
		for _, s := range stores {
			root, e := s.RootHash()
			require.NoError(t, e)
			roots = append(roots, bytes.Clone(root))
			journals = append(journals, s.JournalLen())
		}
		return roots, journals
	}
	pending, journals := snapshot()
	require.Positive(t, journals[0])
	require.Positive(t, journals[1])
	refused := func(name string, want error, attempt func() error) {
		t.Helper()
		before, at := snapshot()
		require.ErrorIs(t, attempt(), want, name)
		after, now := snapshot()
		require.Equal(t, before, after, name)
		require.Equal(t, at, now, name)
	}
	alternatives := func() {
		refused("containment commit", errNativePersistenceOwned, func() error {
			roots, outputs, e := owner.Commit()
			require.Nil(t, roots)
			require.Nil(t, outputs)
			return e
		})
		refused("containment abort", errNativePersistenceOwned, owner.Abort)
		refused("containment recover", errNativePersistenceOwned, owner.Recover)
	}
	alternatives()
	require.NoError(t, owner.nativeBeforeCommit())
	alternatives()
	refused("work during native precommit", ErrExecutionBusy, func() error {
		return owner.Execute(func() (*vmcommon.VMOutput, error) {
			t.Fatal("competing operation entered")
			return nil, nil
		})
	})
	after, at := snapshot()
	require.Equal(t, pending, after)
	require.Equal(t, journals, at)
	// Existing native persistence contract: the outer owner commits both
	// actual stores. Containment receives the observation, not a second write.
	for i, s := range stores {
		root, e := s.Commit()
		require.NoError(t, e)
		require.Equal(t, pending[i], root)
		require.Zero(t, s.JournalLen())
	}
	roots, outputs, err := owner.nativeCommitReceipt()
	require.NoError(t, err)
	require.Equal(t, pending, roots)
	require.Equal(t, []*vmcommon.VMOutput{observed}, outputs)
	alternatives()
	refused("work after native commit", ErrExecutionClosed, func() error {
		return owner.Execute(func() (*vmcommon.VMOutput, error) {
			t.Fatal("closed owner accepted work")
			return nil, nil
		})
	})
	for _, s := range stores {
		require.NoError(t, owner.nativeCommittedFor(s))
	}
	qualAssertContainmentBalance(t, user, 91)
	p, err = peer.GetExistingAccount(addr)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(7), p.(state.PeerAccountHandler).GetAccumulatedFees())
	after, at = snapshot()
	require.Equal(t, pending, after)
	require.Equal(t, []int{0, 0}, at)
}
