package process

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Read already configured historical genesis coordinates only. No import,
// genesis creation, deployment, persistence, or operation is performed.
func TestQualSP218Z4Pin993aOrdinaryConfiguredGenesisReadback(t *testing.T) {
	args := ArgsGenesisBlockCreator{
		GenesisRound: 8, GenesisNonce: 4, GenesisEpoch: 2, StartEpochNum: 7,
		HardForkConfig: config.HardforkConfig{AfterHardFork: true, StartRound: 71, StartNonce: 53, StartEpoch: 7},
	}
	round, nonce, epoch := getGenesisBlocksRoundNonceEpoch(args)
	require.Equal(t, uint64(71), round)
	require.Equal(t, uint64(53), nonce)
	require.Equal(t, uint32(7), epoch)
	require.True(t, mustDoGenesisProcess(args))
}
