package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC canonical witness check for the independently enumerable paid
// original set. It does not claim any indexed original has reached terminal.
func TestC2JNativeDirectFTPaidOriginalIndexCanonicalRead(t *testing.T) {
	w := sp232New(t)
	shard := w.shards[1]
	codec := shard.f.r.codec
	token := []byte("TOKEN-abcdef")
	ceb := w.hash("synthetic CEB")
	epoch := uint64(3)
	first, second := w.hash("synthetic paid original one"), w.hash("synthetic paid original two")
	key, err := directFTPaidIndexKey(codec, token, ceb, epoch)
	require.NoError(t, err)
	raw, err := encodeDirectFTPaidIndex(codec, token, ceb, epoch, [][]byte{first, second}, 4096)
	require.NoError(t, err)
	qualRecordPut(t, shard.store, key, raw)
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	evidence := sp223Evidence(t, shard.witness(key))
	index, err := w.meta.host.ReadCanonicalDirectFTPaidIndex(1, token, ceb, epoch, evidence, 4096)
	require.NoError(t, err)
	originals, origin, asOf, present := index.Snapshot()
	require.True(t, present)
	require.Equal(t, [][]byte{first, second}, originals)
	require.Equal(t, codec.hasher.Compute(string(raw)), index.Proof())
	require.Equal(t, shard.f.hash(shard.f.w.Account.ExecutedHeader), origin)
	require.Equal(t, SourceReceiptCoordinates{Shard: 1, Epoch: 3, Nonce: 12, Round: 21}, asOf)
	originals[0][0] ^= 1
	origin[0] ^= 1
	again, originalOrigin, _, _ := index.Snapshot()
	require.Equal(t, [][]byte{first, second}, again)
	require.Equal(t, shard.f.hash(shard.f.w.Account.ExecutedHeader), originalOrigin)
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(core.MetachainShardId, token, ceb, epoch, evidence, 4096)
	require.Error(t, err)
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(1, token, ceb, epoch+1, evidence, 4096)
	require.Error(t, err, "a different epoch cannot reuse this authenticated item proof")
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(1, token, ceb, epoch, []byte("bad witness"), 4096)
	require.Error(t, err)
	require.False(t, bytes.Equal(first, second))
}
