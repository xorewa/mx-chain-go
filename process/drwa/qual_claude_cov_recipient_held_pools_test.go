package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/trie/factory"
)

// claudeCovHeldPools is the testscommon native pools holder whose trie-node
// pool is the same native storage cacher adapter, sized for every node the
// canonical recipient fixture holds. The testscommon pool keeps at most ten
// trie nodes in memory (testscommon/dataRetriever/poolFactory.go:89); with
// eleven or twelve held nodes, which some random worlds need, the oldest is
// moved to the adapter's backing store, where the held-trie reader does not
// look (Peek, nativeRecipientHeldTrie.go:33), and the read refuses with an
// invalid witness although the case holds every item.
type claudeCovHeldPools struct {
	dataRetriever.PoolsHolder
	trieNodes storage.Cacher
}

func newClaudeCovHeldPools(t *testing.T, native dataRetriever.PoolsHolder) *claudeCovHeldPools {
	t.Helper()
	lru, err := cache.NewCapacityLRU(1000, 1<<24)
	require.NoError(t, err)
	trieNodes, err := storageunit.NewStorageCacherAdapter(lru, testscommon.NewMemDbMock(), factory.NewTrieNodeFactory(),
		&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	return &claudeCovHeldPools{PoolsHolder: native, trieNodes: trieNodes}
}

// TrieNodes returns the sized native trie-node pool.
func (p *claudeCovHeldPools) TrieNodes() storage.Cacher { return p.trieNodes }

// Close closes the sized pool and the native holder.
func (p *claudeCovHeldPools) Close() error {
	if err := p.trieNodes.Close(); err != nil {
		return err
	}
	return p.PoolsHolder.Close()
}
