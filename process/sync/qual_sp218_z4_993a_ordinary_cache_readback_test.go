package sync

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	drMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

// Local cache representation only; no request dispatch, synchronization,
// network or fork/consensus operation.
func TestQualSP218Z4Pin993aOrdinaryLocalCacheReadback(t *testing.T) {
	first := &block.MiniBlockHeader{Hash: []byte("cached ordinary record")}
	second := &block.MiniBlockHeader{Hash: []byte("another ordinary record")}
	local := cache.NewCacherMock()
	local.Put(first.Hash, &block.MiniBlock{}, 0)
	boot := &baseBootstrap{dataPool: &drMock.PoolsHolderStub{
		MiniBlocksCalled: func() storage.Cacher { return local },
	}}
	metadata := []data.MiniBlockHeaderHandler{first, second}
	require.Equal(t, []data.MiniBlockHeaderHandler{second}, boot.getMiniBlocksToSync(metadata))
	local.Put(second.Hash, &block.MiniBlock{}, 0)
	require.Empty(t, boot.getMiniBlocksToSync(metadata))
}

func TestQualSP218Z4Pin993aOrdinaryGenesisHashReadback(t *testing.T) {
	genesis, current := []byte("ordinary genesis identifier"), []byte("ordinary current identifier")
	var displayed []byte
	boot := &baseBootstrap{chainHandler: &testscommon.ChainHandlerStub{
		GetGenesisHeaderHashCalled:      func() []byte { return genesis },
		GetCurrentBlockHeaderHashCalled: func() []byte { return displayed },
	}}
	require.Equal(t, genesis, boot.getCurrentBlockHash())
	displayed = current
	require.Equal(t, current, boot.getCurrentBlockHash())
}
