package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// c17ProjectionMeta returns one committed metablock and its hash.
func c17ProjectionMeta(t *testing.T, shards ...block.ShardData) (*block.MetaBlockV3, []byte) {
	t.Helper()
	meta := &block.MetaBlockV3{Nonce: 40, ShardInfo: shards}
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(meta)
	require.NoError(t, err)
	return meta, blake2b.NewBlake2b().Compute(string(raw))
}

func c17ProjectionImport(source *recipientProjectionSource) *FinalityImport {
	return &FinalityImport{args: ArgsFinalityImport{SelfShardID: 2, Source: source,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b()}}
}

// C17 R58: B1 projects only the inbound SCR miniblocks another shard sent to
// this shard. Own-shard, metachain, other-type, other-sender and
// other-receiver headers are not envelopes, and their identities are not
// examined.
func TestC17R58RecipientProjectionSelectsOnlyInboundForeignSCRMiniblocks(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	inbound := hasher.Compute("c17 inbound scr miniblock")
	short := []byte("short")
	meta, metaHash := c17ProjectionMeta(t,
		// This shard's own and the metachain's headers are skipped whole, so
		// their malformed identities are never read.
		block.ShardData{ShardID: 2, HeaderHash: short, ShardMiniBlockHeaders: []block.MiniBlockHeader{{Hash: short,
			Type: block.SmartContractResultBlock, SenderShardID: 2, ReceiverShardID: 2}}},
		block.ShardData{ShardID: core.MetachainShardId, HeaderHash: short, ShardMiniBlockHeaders: []block.MiniBlockHeader{{Hash: short,
			Type: block.SmartContractResultBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: 2}}},
		block.ShardData{ShardID: 1, Epoch: 9, Nonce: 17, Round: 21, HeaderHash: hasher.Compute("c17 source header"),
			ShardMiniBlockHeaders: []block.MiniBlockHeader{
				{Hash: short, Type: block.TxBlock, SenderShardID: 1, ReceiverShardID: 2},
				{Hash: short, Type: block.SmartContractResultBlock, SenderShardID: 0, ReceiverShardID: 2},
				{Hash: short, Type: block.SmartContractResultBlock, SenderShardID: 1, ReceiverShardID: 0},
				{Hash: inbound, Type: block.SmartContractResultBlock, SenderShardID: 1, ReceiverShardID: 2, TxCount: 5},
			}},
	)
	source := &recipientProjectionSource{header: meta}
	projected, err := c17ProjectionImport(source).recipientEnvelopeProjection(&block.HeaderV3{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}})
	require.NoError(t, err)
	require.Len(t, projected, 1)
	got, ok := projected[string(inbound)]
	require.True(t, ok)
	require.Equal(t, recipientEnvelopeOrigin{producer: 1, epoch: 9, nonce: 17, round: 21, metaHash: metaHash,
		sourceHash: hasher.Compute("c17 source header"), index: 3, count: 5}, got)
}

// C17 R58: each refusal of B1 has its own class. A caller wiring or a header
// of another shard is this node's configuration; a malformed committed
// reference or descriptor is deterministic; this node's missing or unencodable
// metablock is a local record fault. No map is returned on any refusal.
func TestC17R58RecipientProjectionRefusalsKeepTheirClass(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	mini := hasher.Compute("c17 projected miniblock")
	sourceHash := hasher.Compute("c17 projected source")
	inbound := func(hash, header []byte) block.ShardData {
		return block.ShardData{ShardID: 1, HeaderHash: header, ShardMiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash,
			Type: block.SmartContractResultBlock, SenderShardID: 1, ReceiverShardID: 2, TxCount: 1}}}
	}
	good, goodHash := c17ProjectionMeta(t, inbound(mini, sourceHash))
	header := func(hashes ...[]byte) *block.HeaderV3 { return &block.HeaderV3{ShardID: 2, MetaBlockHashes: hashes} }

	t.Run("caller wiring and another shard's header are configuration", func(t *testing.T) {
		var absent *FinalityImport
		_, err := absent.recipientEnvelopeProjection(header(goodHash))
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Contains(t, err.Error(), "recipient envelope projection")
		source := &recipientProjectionSource{header: good}
		f := c17ProjectionImport(source)
		for _, h := range []data.ShardHeaderHandler{nil, &block.HeaderV3{ShardID: 1, MetaBlockHashes: [][]byte{goodHash}}} {
			projected, e := f.recipientEnvelopeProjection(h)
			require.Nil(t, projected)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
			require.Contains(t, e.Error(), "recipient envelope projection")
		}
		f.args.Source = nil
		_, err = f.recipientEnvelopeProjection(header(goodHash))
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Empty(t, source.requested, "a refused wiring reads no metablock")
	})
	t.Run("a malformed committed reference is deterministic", func(t *testing.T) {
		source := &recipientProjectionSource{header: good}
		projected, err := c17ProjectionImport(source).recipientEnvelopeProjection(header(goodHash, []byte("short meta reference")))
		require.Nil(t, projected)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Len(t, source.requested, 1, "the malformed second reference is refused before any read")
	})
	t.Run("a referenced header that is not a metablock is deterministic", func(t *testing.T) {
		source := &recipientProjectionSource{header: &block.HeaderV3{ShardID: core.MetachainShardId}}
		projected, err := c17ProjectionImport(source).recipientEnvelopeProjection(header(goodHash))
		require.Nil(t, projected)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("an unencodable retained metablock is a local record fault", func(t *testing.T) {
		encodeCause := errors.New("selected metablock encoding failure")
		source := &recipientProjectionSource{header: good}
		f := c17ProjectionImport(source)
		f.args.Marshaller = &testscommon.MarshallerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, encodeCause }}
		projected, err := f.recipientEnvelopeProjection(header(goodHash))
		require.Nil(t, projected)
		require.ErrorIs(t, err, encodeCause)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.Contains(t, err.Error(), "referenced metablock encoding")
	})
	for _, tc := range []struct {
		name  string
		shard block.ShardData
	}{
		{"a short miniblock hash", inbound([]byte("short"), sourceHash)},
		{"a short source header hash", inbound(mini, []byte("short"))},
	} {
		t.Run(tc.name+" in an inbound descriptor is deterministic", func(t *testing.T) {
			meta, hash := c17ProjectionMeta(t, tc.shard)
			projected, err := c17ProjectionImport(&recipientProjectionSource{header: meta}).recipientEnvelopeProjection(header(hash))
			require.Nil(t, projected)
			require.ErrorIs(t, err, ErrFinalityImport)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		})
	}
	t.Run("one miniblock projected twice is deterministic", func(t *testing.T) {
		other, otherHash := c17ProjectionMeta(t, inbound(mini, hasher.Compute("c17 second source")))
		source := &recipientProjectionSource{headers: map[string]data.HeaderHandler{string(goodHash): good, string(otherHash): other}}
		projected, err := c17ProjectionImport(source).recipientEnvelopeProjection(header(goodHash, otherHash))
		require.Nil(t, projected)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Equal(t, [][]byte{goodHash, otherHash}, source.requested)
	})
}

// C17 R58: the per-block B1 reader refuses without an owner, outside its own
// executing block, and for a block that is not a shard header; a refused
// projection is not memoized, so the next read projects again.
func TestC17R58RecipientProjectionForBlockBindsTheExecutingShardBlock(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	mini := hasher.Compute("c17 per-block miniblock")
	meta, metaHash := c17ProjectionMeta(t, block.ShardData{ShardID: 1, Nonce: 3, HeaderHash: hasher.Compute("c17 per-block source"),
		ShardMiniBlockHeaders: []block.MiniBlockHeader{{Hash: mini, Type: block.SmartContractResultBlock,
			SenderShardID: 1, ReceiverShardID: 2, TxCount: 2}}})
	bind := func(f *FinalityImport, header data.HeaderHandler) {
		f.header = header
		raw, err := mar.Marshal(header)
		require.NoError(t, err)
		f.executing = hasher.Compute(string(raw))
	}

	var absent *FinalityImport
	_, err := absent.recipientEnvelopeProjectionForBlock()
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Contains(t, err.Error(), "recipient envelope projection owner")

	source := &recipientProjectionSource{header: meta}
	f := c17ProjectionImport(source)
	projected, err := f.recipientEnvelopeProjectionForBlock()
	require.Nil(t, projected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "no executing block is this node's context")
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)

	bind(f, &block.HeaderV3{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}})
	f.header = &block.HeaderV3{ShardID: 2, Nonce: 9, MetaBlockHashes: [][]byte{metaHash}}
	projected, err = f.recipientEnvelopeProjectionForBlock()
	require.Nil(t, projected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "a changed executing block is this node's context")
	require.Contains(t, err.Error(), "executing block identity changed")
	require.Empty(t, source.requested)

	bind(f, &block.MetaBlockV3{Nonce: 41})
	projected, err = f.recipientEnvelopeProjectionForBlock()
	require.Nil(t, projected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Contains(t, err.Error(), "recipient envelope block header")
	require.Empty(t, source.requested)

	missing := errors.New("selected metablock missing")
	bind(f, &block.HeaderV3{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}})
	source.header, source.err = nil, missing
	projected, err = f.recipientEnvelopeProjectionForBlock()
	require.Nil(t, projected)
	require.ErrorIs(t, err, missing)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.False(t, f.recipientEnvelopeMapReady, "a refused projection is not memoized")

	source.header, source.err = meta, nil
	projected, err = f.recipientEnvelopeProjectionForBlock()
	require.NoError(t, err)
	require.Equal(t, uint64(3), projected[string(mini)].nonce)
	require.Equal(t, [][]byte{metaHash, metaHash}, source.requested, "the retry projects again from the committed reference")
	source.header, source.err = nil, missing
	again, err := f.recipientEnvelopeProjectionForBlock()
	require.NoError(t, err, "a projection made in this block is served once more without a read")
	require.Equal(t, projected, again)
	require.Len(t, source.requested, 2)
}
