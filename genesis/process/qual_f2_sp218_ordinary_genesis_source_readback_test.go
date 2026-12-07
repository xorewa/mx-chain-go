package process

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/stretchr/testify/require"
)

// Read only the checked-in ordinary configuration and existing detached
// metadata getters. No genesis constructor, initialization, import, storage,
// deployment, account, or transaction operation is performed.
func TestQualF2SP218OrdinaryGenesisPublicConfigReadback(t *testing.T) {
	cfg, err := common.LoadMainConfig(filepath.Join("..", "..", "cmd", "node", "config", "config.toml"))
	require.NoError(t, err)
	require.False(t, cfg.Hardfork.AfterHardFork)

	// The round and nonce are detached reporting fixture coordinates; the
	// actual genesis epoch comes from the existing typed public config.
	header := &block.Header{Round: 17, Nonce: 23, Epoch: cfg.EpochStartConfig.GenesisEpoch}
	round, nonce, epoch := getGenesisBlocksRoundNonceEpoch(ArgsGenesisBlockCreator{
		GenesisRound: header.GetRound(), GenesisNonce: header.GetNonce(),
		GenesisEpoch: cfg.EpochStartConfig.GenesisEpoch, HardForkConfig: cfg.Hardfork,
	})
	require.Equal(t, header.GetRound(), round)
	require.Equal(t, header.GetNonce(), nonce)
	require.Equal(t, header.GetEpoch(), epoch)
}

// The existing read-only report getter preserves absent versus explicitly
// empty detached indexing metadata without initializing anything.
func TestQualF2SP218OrdinaryGenesisReportAvailability(t *testing.T) {
	absent := &genesisBlockCreator{}
	require.Nil(t, absent.GetIndexingData())
	empty := &genesisBlockCreator{initialIndexingData: make(map[uint32]*genesis.IndexingData)}
	report := empty.GetIndexingData()
	require.NotNil(t, report)
	require.Empty(t, report)
	require.Nil(t, absent.GetIndexingData())
}
