package dataRetriever

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestQualR41PoolsHolderCloseRetainsLastErrorAndClosesEveryPresentCache(t *testing.T) {
	trieErr := errors.New("trie cache close failed")
	peerErr := errors.New("peer cache close failed")
	directErr := errors.New("direct cache close failed")

	for _, tc := range []struct {
		name                 string
		trie, peer, direct   bool
		trieError, peerError error
		directError, want    error
		order                []string
	}{
		{name: "empty holder"},
		{name: "only trie", trie: true, order: []string{"trie"}},
		{name: "trie error survives successful subsequent closes", trie: true, peer: true, direct: true,
			trieError: trieErr, want: trieErr, order: []string{"trie", "peer", "direct"}},
		{name: "later error wins", trie: true, peer: true, direct: true, trieError: trieErr,
			peerError: peerErr, directError: directErr, want: directErr, order: []string{"trie", "peer", "direct"}},
		{name: "missing peer cache", trie: true, direct: true, trieError: trieErr,
			order: []string{"trie", "direct"}, want: trieErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var order []string
			cacheFor := func(present bool, name string, closeErr error) storage.Cacher {
				if !present {
					return nil
				}
				return &cache.CacherStub{CloseCalled: func() error {
					order = append(order, name)
					return closeErr
				}}
			}
			holder := &PoolsHolderMock{
				trieNodes:              cacheFor(tc.trie, "trie", tc.trieError),
				peerAuthentications:    cacheFor(tc.peer, "peer", tc.peerError),
				directSentTransactions: cacheFor(tc.direct, "direct", tc.directError),
			}
			require.ErrorIs(t, holder.Close(), tc.want)
			require.Equal(t, tc.order, order, "each configured cache closes exactly once in native fixture order")
		})
	}
}
