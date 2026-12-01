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

// Standard header DTOs survive the native storage read path. These are local
// metadata objects only; no proof, block opening, promotion or DRWA effect is
// created or exercised by this test.
func TestQualSP222Z8OrdinaryHeaderStorageReadback(t *testing.T) {
	marshaller := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	store := dataRetriever.NewChainStorer()
	store.AddStorer(dataRetriever.BlockHeaderUnit, testscommon.CreateMemUnit())
	store.AddStorer(dataRetriever.MetaBlockUnit, testscommon.CreateMemUnit())
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })

	source := &drwaFinalityEvidence{
		headers:    &pool.HeadersPoolStub{},
		storage:    store,
		marshaller: marshaller,
	}
	for _, scenario := range []struct {
		name   string
		shard  uint32
		unit   dataRetriever.UnitType
		header data.HeaderHandler
	}{
		{name: "ordinary shard", shard: 1, unit: dataRetriever.BlockHeaderUnit,
			header: &block.Header{ShardID: 1, Nonce: 17, Round: 31, Epoch: 3, ChainID: []byte("local-metadata")}},
		{name: "ordinary metachain", shard: core.MetachainShardId, unit: dataRetriever.MetaBlockUnit,
			header: &block.MetaBlock{Nonce: 21, Round: 37, Epoch: 4, ChainID: []byte("local-metadata")}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			raw, err := marshaller.Marshal(scenario.header)
			require.NoError(t, err)
			hash := hasher.Compute(string(raw))
			require.NoError(t, store.Put(scenario.unit, hash, raw))

			view, err := source.Header(scenario.shard, hash)
			require.NoError(t, err)
			require.Equal(t, scenario.header, view)
			encoded, err := marshaller.Marshal(view)
			require.NoError(t, err)
			require.Equal(t, raw, encoded)

			retained, err := store.Get(scenario.unit, hash)
			require.NoError(t, err)
			require.Equal(t, raw, retained)
		})
	}
}
