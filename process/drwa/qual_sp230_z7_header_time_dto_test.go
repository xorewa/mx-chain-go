package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// An independent positive roundtrip of the existing typed header fixture.
// It measures metadata only; no selected canonical action, account or stage
// is supplied, and no equivalence between account nonce and time is inferred.
func TestQualSP230Z7HeaderTimeDTOReadback(t *testing.T) {
	original := &block.HeaderV3{Epoch: 10, ShardID: 1, TimestampMs: 1234567, ChainID: []byte("fixture-A")}
	codec := &marshal.GogoProtoMarshalizer{}
	encoded, err := codec.Marshal(original)
	require.NoError(t, err)
	var decoded block.HeaderV3
	require.NoError(t, codec.Unmarshal(&decoded, encoded))
	require.Equal(t, original, &decoded)
	read := func(header *block.HeaderV3) []byte {
		owner := qualHeaderTimeOwner(t)
		ctx, err := owner.Begin(header)
		require.NoError(t, err)
		ms, err := ctx.Milliseconds()
		require.NoError(t, err)
		require.Equal(t, HeaderMilliseconds(1234567), ms)
		leased, epoch, release, err := ctx.Lease()
		require.NoError(t, err)
		release()
		require.Equal(t, ms, leased)
		require.Equal(t, uint32(10), epoch)
		hash, shard := ctx.HeaderIdentity()
		require.NotEmpty(t, hash)
		require.Equal(t, uint32(1), shard)
		return hash
	}
	require.Equal(t, read(original), read(&decoded))
}
