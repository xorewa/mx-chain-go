package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
)

// The existing native header codecs also serve ordinary stored metadata in
// their later versions. This qualifies only local representation/readback;
// the fixtures are never submitted to any block or finality processor.
func TestQualSP222Z8OrdinaryVersionedHeaderReadback(t *testing.T) {
	marshaller := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	store := dataRetriever.NewChainStorer()
	store.AddStorer(dataRetriever.BlockHeaderUnit, testscommon.CreateMemUnit())
	store.AddStorer(dataRetriever.MetaBlockUnit, testscommon.CreateMemUnit())
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	source := &drwaFinalityEvidence{headers: &pool.HeadersPoolStub{}, storage: store, marshaller: marshaller}

	for _, tc := range []struct {
		name         string
		shard        uint32
		unit         dataRetriever.UnitType
		header       data.HeaderHandler
		nonce, round uint64
		epoch        uint32
	}{
		{name: "shard V2", shard: 1, unit: dataRetriever.BlockHeaderUnit, nonce: 17, round: 37, epoch: 5,
			header: &block.HeaderV2{Header: &block.Header{ShardID: 1, Nonce: 17, Round: 37, Epoch: 5, ChainID: []byte("local-metadata")}}},
		{name: "shard V3", shard: 2, unit: dataRetriever.BlockHeaderUnit, nonce: 18, round: 39, epoch: 6,
			header: &block.HeaderV3{ShardID: 2, Nonce: 18, Round: 39, Epoch: 6, ChainID: []byte("local-metadata"), LastExecutionResult: &block.ExecutionResultInfo{}}},
		{name: "metachain V3", shard: core.MetachainShardId, unit: dataRetriever.MetaBlockUnit, nonce: 19, round: 41, epoch: 7,
			header: &block.MetaBlockV3{Nonce: 19, Round: 41, Epoch: 7, ChainID: []byte("local-metadata"), LastExecutionResult: &block.MetaExecutionResultInfo{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original, err := marshaller.Marshal(tc.header)
			require.NoError(t, err)
			key := hasher.Compute(string(original))
			require.NoError(t, store.Put(tc.unit, key, original))

			view, err := source.Header(tc.shard, key)
			require.NoError(t, err)
			require.IsType(t, tc.header, view)
			require.Equal(t, tc.shard, view.GetShardID())
			require.Equal(t, tc.nonce, view.GetNonce())
			require.Equal(t, tc.round, view.GetRound())
			require.Equal(t, tc.epoch, view.GetEpoch())
			require.Equal(t, []byte("local-metadata"), view.GetChainID())
			encoded, err := marshaller.Marshal(view)
			require.NoError(t, err)
			require.Equal(t, original, encoded)
			retained, err := store.Get(tc.unit, key)
			require.NoError(t, err)
			require.Equal(t, original, retained)
		})
	}
}
