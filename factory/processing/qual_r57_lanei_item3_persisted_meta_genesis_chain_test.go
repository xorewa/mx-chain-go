package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Round 57): the DRWA genesis readers' chain owner of a
// persisted later-epoch start (persistedGenesisChain), on the metachain. Its genesis is
// the persisted history owner's anchored original genesis; every other read
// is the live chain's. Its absence on a classified persisted metachain is
// this node's wiring and a corrupt anchor this node's own record: both
// node-local, never public.
func TestQualR57LaneIPersistedMetaGenesisChainOwner(t *testing.T) {
	restarted, err := r57NewMetaNode(t, true, 0, r57Epoch, "valid")
	require.NoError(t, err)
	history := restarted.source.history
	mar := restarted.pcf.coreData.InternalMarshalizer()
	live := restarted.chain
	chain, err := persistedGenesisChain(history, live, mar)
	require.NoError(t, err)
	require.False(t, chain.IsInterfaceNil())
	genesis := chain.GetGenesisHeader()
	raw, err := mar.Marshal(genesis)
	require.NoError(t, err)
	require.Equal(t, restarted.genesisRaw, raw, "the anchored original genesis, never the placeholder")
	require.Equal(t, restarted.genesisHash, chain.GetGenesisHeaderHash())
	require.Empty(t, live.GetGenesisHeader().GetRootHash())
	// The scoped readmission history reads the genesis nonce from this owner.
	require.Equal(t, live.GetGenesisHeader().GetNonce(), genesis.GetNonce())
	require.Equal(t, restarted.pcf.genesisNonce, genesis.GetNonce())
	require.Equal(t, live.GetCurrentBlockHeaderHash(), chain.GetCurrentBlockHeaderHash(), "every other read is the live chain's")
	var none *drwaPersistedGenesisChain
	require.True(t, none.IsInterfaceNil())

	fresh := *history
	fresh.persisted = false
	for name, tc := range map[string]struct {
		h    *nativeAcceptedHistory
		live data.ChainHandler
		mar  marshal.Marshalizer
	}{
		"no history owner":        {nil, live, mar},
		"not the persisted owner": {&fresh, live, mar},
		"no live chain":           {history, nil, mar},
		"no marshaller":           {history, live, nil},
	} {
		_, err = persistedGenesisChain(tc.h, tc.live, tc.mar)
		require.ErrorIs(t, err, drwa.ErrFinalityImport, name)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
		require.ErrorContains(t, err, "DRWA node configuration", name)
	}
	corrupt := *history
	corrupt.genesis = []byte("not a metachain header")
	_, err = persistedGenesisChain(&corrupt, live, mar)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "this node's own anchor record")
	require.ErrorContains(t, err, "persisted genesis anchor")
	// The anchor read as another role: an execution shard's owner with the
	// metachain anchor, and the metachain owner with a shard header's bytes.
	otherRole := *history
	otherRole.shard = 0
	_, err = persistedGenesisChain(&otherRole, live, mar)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "the anchor is not this role's header")
	shardRaw, err := mar.Marshal(&block.Header{ShardID: 0, Nonce: genesis.GetNonce(), ChainID: []byte(restarted.pcf.coreData.ChainID()),
		RootHash: genesis.GetRootHash()})
	require.NoError(t, err)
	foreign := *history
	foreign.genesis = shardRaw
	_, err = persistedGenesisChain(&foreign, live, mar)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "another role's header is not this role's anchor")
	require.ErrorContains(t, err, "persisted genesis anchor role")
	// The persisted owner's own chain is the anchored owner too.
	own, ok := history.chain.(*drwaPersistedGenesisChain)
	require.True(t, ok, "the persisted history owner reads the anchored genesis")
	require.Equal(t, restarted.genesisHash, own.GetGenesisHeaderHash())
}

// The same owner on an execution shard (a persisted shard's HolderPriorChain
// and its history owner's own chain): the anchored own-shard genesis; a
// corrupt anchor or another role's header is this node's own record.
func TestQualR57LaneIPersistedShardGenesisChainOwner(t *testing.T) {
	restarted, err := r57NewNode(t, r57Shard, true, 0, r57Epoch, "valid")
	require.NoError(t, err)
	history, live, mar := restarted.source.history, restarted.chain, restarted.pcf.coreData.InternalMarshalizer()
	chain, err := persistedGenesisChain(history, live, mar)
	require.NoError(t, err)
	raw, err := mar.Marshal(chain.GetGenesisHeader())
	require.NoError(t, err)
	require.Equal(t, restarted.genesisRaw, raw, "the anchored own-shard genesis")
	require.Equal(t, r57Shard, chain.GetGenesisHeader().GetShardID())
	require.Equal(t, live.GetGenesisHeader().GetNonce(), chain.GetGenesisHeader().GetNonce())
	// Another execution shard's canonical genesis header: decodes, but is
	// not this role's anchor.
	otherShard, err := mar.Marshal(&block.Header{ShardID: 0, ChainID: []byte(restarted.pcf.coreData.ChainID()),
		RootHash: chain.GetGenesisHeader().GetRootHash()})
	require.NoError(t, err)
	for name, anchor := range map[string][]byte{
		"another shard's header": otherShard,
		"corrupt bytes":          []byte("not a shard header"),
		"the metachain's anchor": restarted.pcf.drwaInitialPlaneIdentity().Header(),
	} {
		corrupt := *history
		corrupt.genesis = anchor
		_, err = persistedGenesisChain(&corrupt, live, mar)
		require.ErrorIs(t, err, drwa.ErrFinalityImport, name)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
	}
	own, ok := history.chain.(*drwaPersistedGenesisChain)
	require.True(t, ok, "the persisted shard owner reads the anchored genesis")
	require.Equal(t, restarted.genesisHash, own.GetGenesisHeaderHash())
}
