package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type recipientProjectionSource struct {
	FinalityEvidenceSource
	header    data.HeaderHandler
	headers   map[string]data.HeaderHandler
	err       error
	requested [][]byte
}

func (s *recipientProjectionSource) Header(shard uint32, hash []byte) (data.HeaderHandler, error) {
	if shard != core.MetachainShardId {
		return nil, errors.New("wrong shard")
	}
	s.requested = append(s.requested, bytes.Clone(hash))
	if s.headers != nil {
		return s.headers[string(hash)], s.err
	}
	return s.header, s.err
}

func TestY08RecipientProjectionAcceptsNewestAndSecondNewestReferences(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	source := &recipientProjectionSource{headers: make(map[string]data.HeaderHandler)}
	var hashes [][]byte
	var minis [][]byte
	for i := 0; i < 2; i++ {
		mini := hasher.Compute(string([]byte{byte(i + 1)}))
		minis = append(minis, mini)
		meta := &block.MetaBlockV3{ShardInfo: []block.ShardData{{ShardID: 1, Epoch: 9, Nonce: uint64(17 + i),
			Round: uint64(21 + i), HeaderHash: hasher.Compute(string([]byte{byte(i + 3)})),
			ShardMiniBlockHeaders: []block.MiniBlockHeader{{Hash: mini, Type: block.SmartContractResultBlock,
				SenderShardID: 1, ReceiverShardID: 2, TxCount: 1}}}}}
		raw, err := mar.Marshal(meta)
		require.NoError(t, err)
		hash := hasher.Compute(string(raw))
		hashes = append(hashes, hash)
		source.headers[string(hash)] = meta
	}
	f := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 2, Source: source, Marshaller: mar, Hasher: hasher}}
	projected, err := f.recipientEnvelopeProjection(&block.HeaderV3{ShardID: 2, MetaBlockHashes: hashes})
	require.NoError(t, err)
	require.Len(t, projected, 2)
	for i, mini := range minis {
		require.Equal(t, uint64(17+i), projected[string(mini)].nonce)
	}
	require.Equal(t, hashes, source.requested, "B1 reads every committed reference in block order")
}
func (s *recipientProjectionSource) IsInterfaceNil() bool { return s == nil }

func TestY08RecipientProjectionUsesOnlyCommittedMetablock(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	miniHash := hasher.Compute("mini")
	sourceHash := hasher.Compute("source")
	meta := &block.MetaBlockV3{ShardInfo: []block.ShardData{{ShardID: 1, Epoch: 9, Nonce: 17, Round: 21,
		HeaderHash: sourceHash, ShardMiniBlockHeaders: []block.MiniBlockHeader{{Hash: miniHash,
			Type: block.SmartContractResultBlock, SenderShardID: 1, ReceiverShardID: 2, TxCount: 3}}}}}
	raw, err := mar.Marshal(meta)
	require.NoError(t, err)
	metaHash := hasher.Compute(string(raw))
	source := &recipientProjectionSource{header: meta}
	f := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 2, Source: source, Marshaller: mar, Hasher: hasher}}
	for _, header := range []*block.HeaderV3{
		{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}},
		{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}, Epoch: 10},
	} {
		projected, e := f.recipientEnvelopeProjection(header)
		require.NoError(t, e)
		got := projected[string(miniHash)]
		require.Equal(t, uint32(1), got.producer)
		require.Equal(t, uint32(9), got.epoch)
		require.Equal(t, uint64(17), got.nonce)
		require.Equal(t, uint64(21), got.round)
		require.Equal(t, uint32(3), got.count)
		require.Equal(t, sourceHash, got.sourceHash)
		require.Equal(t, metaHash, source.requested[len(source.requested)-1])
	}
	f.header = &block.HeaderV3{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}}
	blockRaw, err := mar.Marshal(f.header)
	require.NoError(t, err)
	f.executing = hasher.Compute(string(blockRaw))
	source.requested = nil
	_, err = f.recipientEnvelopeProjectionForBlock()
	require.NoError(t, err)
	_, err = f.recipientEnvelopeProjectionForBlock()
	require.NoError(t, err)
	require.Len(t, source.requested, 1)
	// Missing bytes and a hash mismatch are node-local stops, with no map.
	source.header, source.err = nil, errors.New("missing")
	projected, err := f.recipientEnvelopeProjection(&block.HeaderV3{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}})
	require.Nil(t, projected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	source.header, source.err = &block.MetaBlockV3{}, nil
	projected, err = f.recipientEnvelopeProjection(&block.HeaderV3{ShardID: 2, MetaBlockHashes: [][]byte{metaHash}})
	require.Nil(t, projected)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
