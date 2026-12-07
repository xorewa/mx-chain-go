package sync

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/dataRetriever/provider"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Use the native chain data holder as the source of ordinary legacy root and
// shard metadata. No bootstrap initialization, synchronization or consensus.
func TestQualF3SP218OrdinarySyncNativeChainMetadata(t *testing.T) {
	chain, err := blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	genesis := &block.Header{Nonce: 0, Epoch: 0, Round: 0, RootHash: []byte("ordinary genesis root")}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	boot := &baseBootstrap{chainHandler: chain}
	require.Equal(t, genesis.RootHash, boot.getCurrentRootHashLegacy())

	header := &block.Header{Nonce: 6, Epoch: 1, Round: 7, RootHash: []byte("ordinary retained root")}
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(header, header.RootHash))
	require.Equal(t, header.RootHash, boot.getCurrentRootHashLegacy())

	boot.shardCoordinator, err = sharding.NewMultiShardCoordinator(2, 1)
	require.NoError(t, err)
	require.Equal(t, "shard", boot.getShardLabel())
	boot.shardCoordinator, err = sharding.NewMultiShardCoordinator(2, core.MetachainShardId)
	require.NoError(t, err)
	require.Equal(t, "meta", boot.getShardLabel())
}

// A retained ordinary header names two local miniblock data objects. The real
// provider reads them from native cache and storage; no missing-data request,
// block processing, proof, settlement or synchronization path is invoked.
func TestQualF3SP218OrdinarySyncNativeMiniBlockReadback(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	pool, err := cache.NewLRUCache(4)
	require.NoError(t, err)
	storer := testscommon.CreateMemUnit()
	t.Cleanup(func() { require.NoError(t, storer.Close()) })
	nativeProvider, err := provider.NewMiniBlockProvider(provider.ArgMiniBlockProvider{
		MiniBlockPool: pool, MiniBlockStorage: storer, Marshalizer: m,
	})
	require.NoError(t, err)

	first := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0,
		TxHashes: [][]byte{hasher.Compute("ordinary first record")}}
	second := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0,
		TxHashes: [][]byte{hasher.Compute("ordinary second record")}}
	firstBytes, err := m.Marshal(first)
	require.NoError(t, err)
	secondBytes, err := m.Marshal(second)
	require.NoError(t, err)
	firstHash, secondHash := hasher.Compute(string(firstBytes)), hasher.Compute(string(secondBytes))
	header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{
		{Hash: firstHash, TxCount: 1, Type: block.TxBlock},
		{Hash: secondHash, TxCount: 1, Type: block.TxBlock},
	}}
	boot := &baseBootstrap{miniBlocksProvider: nativeProvider}
	pool.Put(firstHash, first, len(firstBytes))
	// The second retained bytes have not yet been added to the local unit.
	// The read helper reflects that ordinary availability state.
	got, err := boot.getHeaderMiniBlocks(header)
	require.ErrorIs(t, err, process.ErrMissingBody)
	require.Nil(t, got)

	require.NoError(t, storer.Put(secondHash, secondBytes))
	got, err = boot.getHeaderMiniBlocks(header)
	require.NoError(t, err)
	require.Equal(t, block.MiniBlockSlice{first, second}, got)

	// The first object's original bytes remain readable from storage after
	// ordinary independent cache eviction.
	require.NoError(t, storer.Put(firstHash, firstBytes))
	pool.Remove(firstHash)
	got, err = boot.getHeaderMiniBlocks(header)
	require.NoError(t, err)
	require.Equal(t, block.MiniBlockSlice{first, second}, got)
	require.Equal(t, firstHash, header.MiniBlockHeaders[0].Hash)
	require.Equal(t, secondHash, header.MiniBlockHeaders[1].Hash)
}
