package state_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	coreComp "github.com/multiversx/mx-chain-go/factory/core"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

type pre10CStateNode struct {
	Hash, Bytes []byte
}

type pre10CStateTree struct {
	Root  []byte
	Nodes []pre10CStateNode
}

type pre10CStateCheckpoint struct {
	User, Peer  pre10CStateTree
	Data        []pre10CStateTree
	UserRecords [][]byte
	PeerRecords [][]byte
}

// Local ordinary fixture only: these roots are produced by the native writers,
// not by consensus, and are not authenticated historical header inputs.
func pre10CStateObserveRetained(t *testing.T, enforce bool) []pre10CStateCheckpoint {
	t.Helper()
	dir := t.TempDir()
	userIDs := [][]byte{bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)}
	peerIDs := [][]byte{bytes.Repeat([]byte{0x41}, 96), bytes.Repeat([]byte{0x42}, 96)}
	keys := [][]byte{[]byte("ordinary/key-a"), []byte("ordinary/key-b")}
	value := func(generation, account, key int) []byte {
		return []byte(fmt.Sprintf("ordinary-value/%d/%d/%d", generation, account, key))
	}

	coreFactory, err := coreComp.NewCoreComponentsFactory(componentsMock.GetCoreArgs())
	require.NoError(t, err)
	cc, err := coreComp.NewManagedCoreComponents(coreFactory)
	require.NoError(t, err)
	require.NoError(t, cc.Create())
	t.Cleanup(func() { require.NoError(t, cc.Close()) })
	hasher := cc.Hasher()

	// Open fresh native persistent storage and creator objects on each call.
	// Retention here is intentionally local with pruning/snapshots disabled,
	// as in the existing state-factory ordinary fixtures.
	open := func() (state.AccountsAdapter, state.AccountsAdapter, state.AccountsAdapter, func()) {
		t.Helper()
		users := integrationtests.CreateStorer(filepath.Join(dir, "users"))
		peers := integrationtests.CreateStorer(filepath.Join(dir, "peers"))
		require.NotNil(t, users)
		require.NotNil(t, peers)
		storage := dataRetriever.NewChainStorer()
		storage.AddStorer(dataRetriever.UserAccountsUnit, users)
		storage.AddStorer(dataRetriever.PeerAccountsUnit, peers)
		args := componentsMock.GetStateFactoryArgs(cc, componentsMock.GetStatusCoreComponents())
		args.StorageService = storage
		args.ChainHandler = &testscommon.ChainHandlerStub{}
		args.Config.StateTriesConfig.SnapshotsEnabled = false
		args.Config.StateTriesConfig.AccountsStatePruningEnabled = false
		args.Config.StateTriesConfig.PeerStatePruningEnabled = false
		f, e := stateComp.NewStateComponentsFactory(args)
		require.NoError(t, e)
		managed, e := stateComp.NewManagedStateComponents(f)
		require.NoError(t, e)
		require.NoError(t, managed.Create())
		closeStore := func() { require.NoError(t, managed.Close()) }
		t.Cleanup(closeStore)
		user, proposal, peer := managed.AccountsAdapter(), managed.AccountsAdapterProposal(), managed.PeerAccounts()
		require.NotSame(t, user, proposal)
		require.NotSame(t, user, peer)
		require.NotSame(t, proposal, peer)
		if enforce {
			for _, db := range []state.AccountsAdapter{user, proposal, peer} {
				policy, ok := db.(interface {
					EnforceRollbackFailure()
					RollbackFailureEnforced() bool
				})
				require.True(t, ok)
				policy.EnforceRollbackFailure()
				require.True(t, policy.RollbackFailureEnforced())
			}
		}
		return user, proposal, peer, closeStore
	}

	tree := func(db state.AccountsAdapter, root []byte) pre10CStateTree {
		t.Helper()
		view, e := db.GetTrie(root)
		require.NoError(t, e)
		gotRoot, e := view.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, gotRoot)
		hashes, e := view.GetAllHashes()
		require.NoError(t, e)
		require.Greater(t, len(hashes), 1, "exercise descendants as well as the root")
		require.Contains(t, hashes, root)
		sort.Slice(hashes, func(i, j int) bool { return bytes.Compare(hashes[i], hashes[j]) < 0 })
		result := pre10CStateTree{Root: bytes.Clone(root)}
		for _, hash := range hashes {
			raw, readErr := view.GetSerializedNode(hash)
			require.NoError(t, readErr)
			require.NotEmpty(t, raw)
			require.Equal(t, hash, hasher.Compute(string(raw)), "retained node bytes must name their actual content")
			result.Nodes = append(result.Nodes, pre10CStateNode{bytes.Clone(hash), bytes.Clone(raw)})
		}
		return result
	}
	roots := func(stores ...state.AccountsAdapter) [][]byte {
		t.Helper()
		out := make([][]byte, 0, len(stores))
		for _, db := range stores {
			root, e := db.RootHash()
			require.NoError(t, e)
			require.Zero(t, db.JournalLen())
			out = append(out, bytes.Clone(root))
		}
		return out
	}

	observe := func(user, proposal, peer state.AccountsAdapter, userRoot, peerRoot []byte, generation int) pre10CStateCheckpoint {
		t.Helper()
		require.Equal(t, [][]byte{userRoot, userRoot, peerRoot}, roots(user, proposal, peer))
		out := pre10CStateCheckpoint{User: tree(user, userRoot), Peer: tree(peer, peerRoot)}
		require.Equal(t, out.User, tree(proposal, userRoot))
		userTrie, e := user.GetTrie(userRoot)
		require.NoError(t, e)
		peerTrie, e := peer.GetTrie(peerRoot)
		require.NoError(t, e)
		for i, id := range userIDs {
			raw, _, readErr := userTrie.Get(id)
			require.NoError(t, readErr)
			require.NotEmpty(t, raw)
			out.UserRecords = append(out.UserRecords, bytes.Clone(raw))
			for _, db := range []state.AccountsAdapter{user, proposal} {
				a, e := db.GetExistingAccount(id)
				require.NoError(t, e)
				u := a.(state.UserAccountHandler)
				require.Equal(t, big.NewInt(int64(generation*(i+11))), u.GetBalance())
				require.EqualValues(t, generation, u.GetNonce())
				require.NotEmpty(t, u.GetRootHash())
				for k, key := range keys {
					got, _, e := u.RetrieveValue(key)
					require.NoError(t, e)
					require.Equal(t, value(generation, i, k), got)
				}
				if db == user {
					out.Data = append(out.Data, tree(db, u.GetRootHash()))
				} else {
					require.Equal(t, out.Data[i], tree(db, u.GetRootHash()))
				}
			}
		}
		for i, id := range peerIDs {
			raw, _, e := peerTrie.Get(id)
			require.NoError(t, e)
			require.NotEmpty(t, raw)
			out.PeerRecords = append(out.PeerRecords, bytes.Clone(raw))
			a, e := peer.GetExistingAccount(id)
			require.NoError(t, e)
			p := a.(state.PeerAccountHandler)
			require.Equal(t, id, p.GetBLSPublicKey())
			require.Equal(t, userIDs[i], p.GetRewardAddress())
			require.EqualValues(t, generation*(i+31), p.GetRating())
			require.Equal(t, big.NewInt(int64(generation*(i+7))), p.GetAccumulatedFees())
		}
		require.Equal(t, [][]byte{userRoot, userRoot, peerRoot}, roots(user, proposal, peer))
		return out
	}

	user, proposal, peer, closeFirst := open()
	require.Equal(t, [][]byte{common.EmptyTrieHash, common.EmptyTrieHash, common.EmptyTrieHash}, roots(user, proposal, peer))
	var checkpoints []pre10CStateCheckpoint
	for generation := 1; generation <= 2; generation++ {
		for i, id := range userIDs {
			a, e := user.LoadAccount(id)
			require.NoError(t, e)
			u := a.(state.UserAccountHandler)
			require.NoError(t, u.AddToBalance(big.NewInt(int64(i+11))))
			u.IncreaseNonce(1)
			for k, key := range keys {
				require.NoError(t, u.SaveKeyValue(key, value(generation, i, k)))
			}
			require.NoError(t, user.SaveAccount(u))
		}
		for i, id := range peerIDs {
			a, e := peer.LoadAccount(id)
			require.NoError(t, e)
			p := a.(state.PeerAccountHandler)
			require.NoError(t, p.SetBLSPublicKey(id))
			require.NoError(t, p.SetRewardAddress(userIDs[i]))
			p.SetRating(uint32(generation * (i + 31)))
			p.AddToAccumulatedFees(big.NewInt(int64(i + 7)))
			require.NoError(t, peer.SaveAccount(p))
		}
		require.Positive(t, user.JournalLen())
		require.Positive(t, peer.JournalLen())
		userRoot, e := user.Commit()
		require.NoError(t, e)
		peerRoot, e := peer.Commit()
		require.NoError(t, e)
		require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(userRoot)))
		checkpoints = append(checkpoints, observe(user, proposal, peer, userRoot, peerRoot, generation))
	}
	require.NotEqual(t, checkpoints[0].User.Root, checkpoints[1].User.Root)
	require.NotEqual(t, checkpoints[0].Peer.Root, checkpoints[1].Peer.Root)
	for i := range userIDs {
		require.NotEqual(t, checkpoints[0].Data[i].Root, checkpoints[1].Data[i].Root)
	}
	closeFirst()

	// No hot cache or old adapter is reused. Reopen against both historical
	// writer roots, newest -> older -> newest; record and descendant bytes must
	// match the original commit, not the other generation.
	coldUser, coldProposal, coldPeer, _ := open()
	require.NotSame(t, user, coldUser)
	require.NotSame(t, peer, coldPeer)
	for _, generation := range []int{2, 1, 2} {
		want := checkpoints[generation-1]
		for _, db := range []state.AccountsAdapter{coldUser, coldProposal} {
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(want.User.Root)))
		}
		require.NoError(t, coldPeer.RecreateTrie(holders.NewDefaultRootHashesHolder(want.Peer.Root)))
		require.Equal(t, want, observe(coldUser, coldProposal, coldPeer, want.User.Root, want.Peer.Root, generation))
		// An ordinary unavailable-root read is exact and read-only. The same
		// reader immediately reads its retained root again after the refusal.
		for i, db := range []state.AccountsAdapter{coldUser, coldProposal, coldPeer} {
			before := roots(coldUser, coldProposal, coldPeer)
			current, e := db.GetTrie(before[i])
			require.NoError(t, e)
			missing := hasher.Compute("ordinary absent retained checkpoint")
			for _, root := range before {
				require.NotEqual(t, root, missing)
			}
			got, e := db.GetTrie(missing)
			wantError := core.NewGetNodeFromDBErrWithKey(missing, trie.ErrKeyNotFound, current.GetStorageManager().GetIdentifier())
			require.EqualError(t, e, wantError.Error())
			// The error text excludes the storage identifier. Compare the native
			// structured error as well (type, cause, absent key and owner).
			require.IsType(t, wantError, e)
			require.Equal(t, wantError, e)
			require.Nil(t, got)
			require.Equal(t, before, roots(coldUser, coldProposal, coldPeer))
			restored := tree(db, before[i])
			if i == 2 {
				require.Equal(t, want.Peer, restored)
			} else {
				require.Equal(t, want.User, restored)
			}
			require.Equal(t, before, roots(coldUser, coldProposal, coldPeer))
		}
	}
	return checkpoints
}

func TestQualPre10CStateRetainedOrdinary(t *testing.T) {
	got := pre10CStateObserveRetained(t, false)
	raw, err := json.Marshal(got)
	require.NoError(t, err)
	// Exact bytes, including all retained node encodings, compared against the
	// same ordinary control on the pinned upstream candidate.
	t.Logf("CSTATE-ORDINARY %x", sha256.Sum256(raw))
}

func TestQualPre10CStateRetainedEnforcementEquivalence(t *testing.T) {
	ordinary := pre10CStateObserveRetained(t, false)
	enforced := pre10CStateObserveRetained(t, true)
	require.Equal(t, ordinary, enforced)
}
