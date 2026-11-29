package process

import (
	"testing"

	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/stretchr/testify/require"
)

// Only detached ordinary genesis report metadata; no genesis creation, account,
// deployment, storage or transaction processing is performed.
func TestQualSP218Z2OrdinaryIndexMetadata(t *testing.T) {
	first := &genesis.IndexingData{}
	second := &genesis.IndexingData{}
	holder := &genesisBlockCreator{
		initialIndexingData: map[uint32]*genesis.IndexingData{7: first, 11: second},
	}
	got := holder.GetIndexingData()
	require.Len(t, got, 2)
	require.Same(t, first, got[7])
	require.Same(t, second, got[11])

	round, nonce, epoch := getGenesisBlocksRoundNonceEpoch(ArgsGenesisBlockCreator{
		GenesisRound: 17, GenesisNonce: 23, GenesisEpoch: 5,
	})
	require.Equal(t, uint64(17), round)
	require.Equal(t, uint64(23), nonce)
	require.Equal(t, uint32(5), epoch)
}
