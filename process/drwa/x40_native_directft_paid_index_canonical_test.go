package drwa

import (
	"bytes"
	"encoding/binary"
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
	_, err = directFTPaidIndexKey(nil, token, ceb, epoch)
	require.ErrorIs(t, err, errDirectHolderRoute)
	tooSmall := *codec
	tooSmall.maxBytes = 1
	_, err = directFTPaidIndexKey(&tooSmall, token, ceb, epoch)
	require.Error(t, err, "a frame exceeding the selected key bound cannot become a paid index")
	raw, err := encodeDirectFTPaidIndex(codec, token, ceb, epoch, [][]byte{first, second}, 4096)
	require.NoError(t, err)
	qualRecordPut(t, shard.store, key, raw)
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	evidence := sp223Evidence(t, shard.witness(key))
	w.meta.host.cache = &convergenceProofCache{nodes: map[string][]byte{}}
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
	// SYNTHETIC TEST-ONLY: the decoder accepts the exact native ordered
	// encoding and refuses foreign fields, counts and repeated originals.
	_, err = encodeDirectFTPaidIndex(codec, token, ceb, epoch, nil, 4096)
	require.ErrorIs(t, err, errDirectHolderRoute)
	_, err = encodeDirectFTPaidIndex(codec, token, ceb, epoch, [][]byte{{1}}, 4096)
	require.ErrorIs(t, err, errDirectHolderRoute)
	_, err = encodeDirectFTPaidIndex(codec, token, ceb, epoch, [][]byte{first, first}, 4096)
	require.ErrorIs(t, err, errDirectHolderRoute)
	_, err = encodeDirectFTPaidIndex(codec, token, ceb, epoch, [][]byte{first, second}, len(raw)-1)
	require.ErrorIs(t, err, errDirectHolderRoute)
	_, err = decodeDirectFTPaidIndex(nil, raw, token, ceb, epoch, 4096)
	require.ErrorIs(t, err, errDirectHolderRoute)
	fields, err := codec.unframeBatch(true, raw, 7)
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		edit func([][]byte)
	}{
		{"wrong version", func(f [][]byte) { f[1] = []byte{2} }},
		{"zero count", func(f [][]byte) { binary.BigEndian.PutUint32(f[5], 0) }},
		{"count exceeds body", func(f [][]byte) { binary.BigEndian.PutUint32(f[5], 3) }},
		{"duplicate original", func(f [][]byte) {
			f[6], err = codec.frameBatch(true, first, first)
			require.NoError(t, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := make([][]byte, len(fields))
			for n, field := range fields {
				altered[n] = bytes.Clone(field)
			}
			tc.edit(altered)
			candidate, frameErr := codec.frameBatch(true, altered...)
			require.NoError(t, frameErr)
			_, decodeErr := decodeDirectFTPaidIndex(codec, candidate, token, ceb, epoch, 4096)
			require.Error(t, decodeErr)
		})
	}
	account, err := codec.state.systemAccount()
	require.NoError(t, err)
	_, _, err = nextDirectFTPaidIndex(nil, account, token, ceb, first, epoch, 4096)
	require.ErrorIs(t, err, errDirectHolderRoute)
	_, _, err = nextDirectFTPaidIndex(codec, account, nil, ceb, first, epoch, 4096)
	require.ErrorIs(t, err, errDirectHolderRoute)
	third := w.hash("synthetic paid original three")
	nextKey, nextRaw, err := nextDirectFTPaidIndex(codec, account, token, ceb, third, epoch, 4096)
	require.NoError(t, err)
	require.Equal(t, key, nextKey)
	prepared, err := decodeDirectFTPaidIndex(codec, nextRaw, token, ceb, epoch, 4096)
	require.NoError(t, err)
	require.Equal(t, [][]byte{first, second, third}, prepared)
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(core.MetachainShardId, token, ceb, epoch, evidence, 4096)
	require.Error(t, err)
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(1, token, ceb, epoch+1, evidence, 4096)
	require.Error(t, err, "a different epoch cannot reuse this authenticated item proof")
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(1, token, ceb, epoch, []byte("bad witness"), 4096)
	require.Error(t, err)
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(1, nil, ceb, epoch, evidence, 4096)
	require.Error(t, err, "a malformed token cannot select a paid-original index")
	qualRecordPut(t, shard.store, key, []byte{0xff})
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	corruptEvidence := sp223Evidence(t, shard.witness(key))
	before, err := shard.store.RootHash()
	require.NoError(t, err)
	journal := shard.store.JournalLen()
	_, err = w.meta.host.ReadCanonicalDirectFTPaidIndex(1, token, ceb, epoch, corruptEvidence, 4096)
	require.Error(t, err, "a proved item with malformed native index bytes is refused")
	after, err := shard.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, shard.store.JournalLen())
	account, err = codec.state.systemAccount()
	require.NoError(t, err)
	_, _, err = nextDirectFTPaidIndex(codec, account, token, ceb, first, epoch, 4096)
	require.Error(t, err, "an already protected but malformed index cannot be extended")
	require.False(t, bytes.Equal(first, second))
}
