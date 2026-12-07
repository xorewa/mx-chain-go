package trie_test

import (
	"bytes"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// These counters observe ordinary native trie calls, delegating all actual
// hashing and storage to the existing implementations. They are not gas
// counters and do not change trie, account, funding or authorization code.
type ordinaryResourceHasher struct {
	hashing.Hasher
	calls, inputBytes atomic.Uint64
}

func (h *ordinaryResourceHasher) Compute(input string) []byte {
	h.calls.Add(1)
	h.inputBytes.Add(uint64(len(input)))
	return h.Hasher.Compute(input)
}

type ordinaryResourceStorer struct {
	*testscommon.SnapshotPruningStorerMock
	gets, getBytes, puts, putBytes atomic.Uint64
}

func (s *ordinaryResourceStorer) Get(key []byte) ([]byte, error) {
	value, err := s.SnapshotPruningStorerMock.Get(key)
	s.gets.Add(1)
	if err == nil {
		s.getBytes.Add(uint64(len(value)))
	}
	return value, err
}

func (s *ordinaryResourceStorer) Put(key, value []byte) error {
	err := s.SnapshotPruningStorerMock.Put(key, value)
	s.puts.Add(1)
	if err == nil {
		s.putBytes.Add(uint64(len(value)))
	}
	return err
}

type ordinaryTrieWork struct {
	HashCalls, HashInputBytes, StoreGets, RetrievedBytes, StorePuts, WrittenBytes uint64
}

func observeOrdinaryTrieWork(h *ordinaryResourceHasher, s *ordinaryResourceStorer) ordinaryTrieWork {
	return ordinaryTrieWork{
		HashCalls: h.calls.Swap(0), HashInputBytes: h.inputBytes.Swap(0),
		StoreGets: s.gets.Swap(0), RetrievedBytes: s.getBytes.Swap(0),
		StorePuts: s.puts.Swap(0), WrittenBytes: s.putBytes.Swap(0),
	}
}

// Owner205 asks for measured components before any candidate resource
// selection. The three byte widths are the exact proposed dependency-material
// lengths (191, 939 and 1435) in the existing C01 handoff. The payloads are
// ordinary repeated bytes, not programme, manifest, policy or authority data.
// No execution, transaction, protected state or trie proof is constructed.
func TestQualSP279OrdinaryNativeTrieResourceComponents(t *testing.T) {
	for _, width := range []int{191, 939, 1435} {
		t.Run(fmt.Sprintf("width_%d", width), func(t *testing.T) {
			store := &ordinaryResourceStorer{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
			hasher := &ordinaryResourceHasher{Hasher: blake2b.NewBlake2b()}
			codec := &marshal.GogoProtoMarshalizer{}
			args := trie.GetDefaultTrieStorageManagerParameters()
			args.MainStorer, args.Hasher, args.Marshalizer = store, hasher, codec
			manager, err := trie.NewTrieStorageManager(args)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })

			// Same ordinary trie topology for every width, using the native
			// upstream trie constructor and its ordinary test memory limit.
			instance, err := trie.NewTrie(manager, codec, hasher, &enableEpochsHandlerMock.EnableEpochsHandlerStub{}, 1)
			require.NoError(t, err)
			_ = observeOrdinaryTrieWork(hasher, store)
			targetKey := []byte("ordinary/b")
			payload := bytes.Repeat([]byte{0x56}, width)
			require.NoError(t, instance.Update([]byte("ordinary/a"), []byte("first")))
			require.NoError(t, instance.Update(targetKey, payload))
			require.NoError(t, instance.Update([]byte("ordinary/c"), []byte("third")))
			update := observeOrdinaryTrieWork(hasher, store)

			require.NoError(t, instance.Commit())
			root, err := instance.RootHash()
			require.NoError(t, err)
			require.Len(t, root, hasher.Size())
			commit := observeOrdinaryTrieWork(hasher, store)
			require.Positive(t, commit.StorePuts)
			require.Positive(t, commit.HashCalls)

			warmValue, warmDepth, err := instance.Get(targetKey)
			require.NoError(t, err)
			require.Equal(t, payload, warmValue)
			warm := observeOrdinaryTrieWork(hasher, store)

			reopened, err := instance.Recreate(holders.NewDefaultRootHashesHolder(root))
			require.NoError(t, err)
			reopenedRoot, err := reopened.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, reopenedRoot)
			reopen := observeOrdinaryTrieWork(hasher, store)
			require.Positive(t, reopen.StoreGets)

			reopenedValue, reopenedDepth, err := reopened.Get(targetKey)
			require.NoError(t, err)
			require.Equal(t, payload, reopenedValue)
			require.Equal(t, warmDepth, reopenedDepth)
			read := observeOrdinaryTrieWork(hasher, store)
			require.Zero(t, read.StorePuts)

			statReader, ok := reopened.(common.TrieStats)
			require.True(t, ok)
			stats, err := statReader.GetTrieStats("ordinary-fixture", root)
			require.NoError(t, err)
			require.Equal(t, uint64(3), stats.GetNumLeafNodes())
			require.Positive(t, stats.GetTotalNumNodes())
			require.GreaterOrEqual(t, stats.GetTotalNodesSize(), uint64(width))
			_ = observeOrdinaryTrieWork(hasher, store) // separately scoped statistics traversal

			t.Logf("ordinary trie width=%d update=%+v commit=%+v warm_read=%+v reopen=%+v reopened_read=%+v read_depth=%d persisted_nodes=%d persisted_node_bytes=%d max_depth=%d",
				width, update, commit, warm, reopen, read, reopenedDepth, stats.GetTotalNumNodes(), stats.GetTotalNodesSize(), stats.GetMaxTrieDepth())
		})
	}
}
