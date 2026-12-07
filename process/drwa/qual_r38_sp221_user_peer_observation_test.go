package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test-local healthy owner composition with one actual user trie and one
// actual peer trie. The peer identifiers are fixture metadata, not validator
// identities. The two successful generations exercise ordinary epoch
// accounting and native root/readback alongside the accepted VM observations.
func TestQualR38SP221HealthyUserPeerEpochObservation(t *testing.T) {
	for _, mode := range []string{"local-owner", "outer-owner"} {
		t.Run(mode, func(t *testing.T) {
			qualR38SP221HealthyUserPeerEpochObservation(t, mode == "outer-owner")
		})
	}
}

func qualR38SP221HealthyUserPeerEpochObservation(t *testing.T, outer bool) {
	user := qualContainmentStore(t)
	args, _ := qualContainmentArgs(t)
	args.AccountFactory = factory.NewPeerAccountCreator()
	peer, err := state.NewPeerAccountsDB(args)
	require.NoError(t, err)
	address := bytes.Repeat([]byte{0x45}, 96)
	account, err := peer.LoadAccount(address)
	require.NoError(t, err)
	initial := account.(state.PeerAccountHandler)
	initial.SetRating(12)
	initial.SetTempRating(18)
	require.NoError(t, peer.SaveAccount(initial))
	_, err = peer.Commit()
	require.NoError(t, err)

	check := func(roots [][]byte, balance, fees int64, rating, selected, leader, totalLeader, validator, totalValidator uint32) {
		t.Helper()
		require.Len(t, roots, 2)
		require.NoError(t, user.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
		require.NoError(t, peer.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[1])))
		qualAssertContainmentBalance(t, user, balance)
		account, err := peer.GetExistingAccount(address)
		require.NoError(t, err)
		p := account.(state.PeerAccountHandler)
		require.Equal(t, address, p.AddressBytes())
		require.Equal(t, big.NewInt(fees), p.GetAccumulatedFees())
		require.Equal(t, rating, p.GetRating())
		require.Equal(t, selected, p.GetNumSelectedInSuccessBlocks())
		require.Equal(t, leader, p.GetLeaderSuccessRate().GetNumSuccess())
		require.Equal(t, totalLeader, p.GetTotalLeaderSuccessRate().GetNumSuccess())
		require.Equal(t, validator, p.GetValidatorSuccessRate().GetNumSuccess())
		require.Equal(t, totalValidator, p.GetTotalValidatorSuccessRate().GetNumSuccess())
		for index, store := range []state.AccountsAdapter{user, peer} {
			actual, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, roots[index], actual)
			require.Zero(t, store.JournalLen())
		}
	}
	observation := func(label string, gas uint64) *vmcommon.VMOutput {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, ReturnData: [][]byte{[]byte(label)}, GasRemaining: gas,
			Logs: []*vmcommon.LogEntry{{Address: []byte("ordinary-epoch-display"), Identifier: []byte(label)}}}
	}
	newOwner := func() (*RollbackContainment, error) {
		if outer {
			return newNativeRollbackContainment(user, peer)
		}
		return NewRollbackContainment(user, peer)
	}
	commit := func(owner *RollbackContainment) ([][]byte, []*vmcommon.VMOutput, error) {
		if !outer {
			return owner.Commit()
		}
		// This test-scoped outer owner holds the actual native account
		// adapters and finalizes each once. The containment boundary only
		// receives the successful commit receipt, never commits on its own.
		require.NoError(t, owner.nativeBeforeCommit())
		left, err := user.Commit()
		require.NoError(t, err)
		right, err := peer.Commit()
		require.NoError(t, err)
		roots, outputs, err := owner.nativeCommitReceipt()
		require.NoError(t, err)
		require.Equal(t, [][]byte{left, right}, roots)
		return roots, outputs, err
	}
	owner, err := newOwner()
	require.NoError(t, err)
	require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
		require.NoError(t, qualContainmentBalance(user, 93))
		account, err := peer.LoadAccount(address)
		require.NoError(t, err)
		p := account.(state.PeerAccountHandler)
		p.AddToAccumulatedFees(big.NewInt(7))
		p.IncreaseLeaderSuccessRate(2)
		p.IncreaseValidatorSuccessRate(3)
		p.IncreaseNumSelectedInSuccessBlocks()
		require.NoError(t, peer.SaveAccount(p))
		return observation("first", 17), nil
	}))
	firstRoots, outputs, err := commit(owner)
	require.NoError(t, err)
	require.Equal(t, []*vmcommon.VMOutput{observation("first", 17)}, outputs)
	check(firstRoots, 93, 7, 12, 1, 2, 0, 3, 0)

	owner, err = newOwner()
	require.NoError(t, err)
	require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
		require.NoError(t, qualContainmentBalance(user, 91))
		account, err := peer.LoadAccount(address)
		require.NoError(t, err)
		p := account.(state.PeerAccountHandler)
		p.ResetAtNewEpoch()
		p.AddToAccumulatedFees(big.NewInt(2))
		p.IncreaseLeaderSuccessRate(1)
		p.IncreaseValidatorSuccessRate(1)
		p.IncreaseNumSelectedInSuccessBlocks()
		require.NoError(t, peer.SaveAccount(p))
		return observation("second", 13), nil
	}))
	secondRoots, outputs, err := commit(owner)
	require.NoError(t, err)
	require.Equal(t, []*vmcommon.VMOutput{observation("second", 13)}, outputs)
	require.NotEqual(t, firstRoots[0], secondRoots[0])
	require.NotEqual(t, firstRoots[1], secondRoots[1])
	check(secondRoots, 91, 2, 18, 1, 1, 2, 1, 3)
}
