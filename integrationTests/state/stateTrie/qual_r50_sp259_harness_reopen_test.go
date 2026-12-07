package stateTrie

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

// Ordinary comparator for the multi-node harness. The harness accepts a disk
// trie store but creates its chain storers and genesis anew. Recreating an
// explicit committed account root is not native node bootstrap or DRWA mode
// admission. No protected operation or synthetic authority is installed.
func TestQualR50SP259HarnessOrdinaryDiskReopen(t *testing.T) {
	open := func(path string) (*integrationTests.TestProcessorNode, func()) {
		t.Helper()
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100})
		require.NoError(t, err)
		db, err := storageunit.NewDB(storageunit.ArgDB{DBType: storageunit.LvlDBSerial, Path: path, BatchDelaySeconds: 1, MaxBatchSize: 10, MaxOpenFiles: 10})
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(cache, db)
		require.NoError(t, err)
		n := integrationTests.NewTestProcessorNode(integrationTests.ArgTestProcessorNode{
			MaxShards: 1, NodeShardId: 0, TxSignPrivKeyShardId: 0, TrieStore: unit,
		})
		manager := n.TrieStorageManagers[dataRetriever.UserAccountsUnit.String()]
		require.NotNil(t, manager)
		closed := false
		closeNode := func() {
			if closed {
				return
			}
			closed = true
			n.Close()
			require.NoError(t, n.AccntState.Close())
			require.NoError(t, n.AccntStateProposal.Close())
			require.NoError(t, n.PeerState.Close())
			require.NoError(t, manager.Close())
			require.NoError(t, n.Storage.CloseAll())
			require.True(t, manager.IsClosed())
		}
		t.Cleanup(closeNode)
		return n, closeNode
	}

	path := filepath.Join(t.TempDir(), "node")
	peer, _ := open(filepath.Join(t.TempDir(), "peer"))
	n, closeNode := open(path)
	address := bytes.Repeat([]byte{43}, 32)
	credit := func(n *integrationTests.TestProcessorNode, amount int64) []byte {
		t.Helper()
		a, err := n.AccntState.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(amount)))
		require.NoError(t, n.AccntState.SaveAccount(a))
		root, err := n.AccntState.Commit()
		require.NoError(t, err)
		return bytes.Clone(root)
	}
	check := func(n *integrationTests.TestProcessorNode, root []byte, amount int64) {
		t.Helper()
		got, err := n.AccntState.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		a, err := n.AccntState.GetExistingAccount(address)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(amount), a.(state.UserAccountHandler).GetBalance())
		require.Zero(t, n.AccntState.JournalLen())
	}
	root := credit(n, 11)
	peerRoot := credit(peer, 11)
	check(n, root, 11)
	check(peer, peerRoot, 11)
	closeNode()

	restarted, _ := open(path)
	require.NoError(t, restarted.AccntState.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	check(restarted, root, 11)
	check(peer, peerRoot, 11)
	next := credit(restarted, 7)
	peerNext := credit(peer, 7)
	check(restarted, next, 18)
	check(peer, peerNext, 18)
	require.NotEqual(t, root, next)
	t.Log("ordinary disk-backed harness node closed/reconstructed; explicit retained account root and continued ordinary account commits verified; not chain bootstrap")
}
