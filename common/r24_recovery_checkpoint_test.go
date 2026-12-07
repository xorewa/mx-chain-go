package common_test

import (
	"encoding/hex"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestR24RecoveryCheckpointValidationAndOwnership(t *testing.T) {
	hash := make([]byte, common.HashSize)
	hash[0] = 42
	cfg := func() *config.Config {
		return &config.Config{
			HardforkRoundExclusions: []config.HardforkRoundExclusionConfig{{StartRound: 11, EndRound: 19}},
			HardforkRecoveryCheckpoint: config.HardforkRecoveryCheckpointConfig{Enabled: true, Round: 10,
				Headers: []config.HardforkRecoveryHeaderConfig{{ShardID: 0, Hash: hex.EncodeToString(hash)}, {ShardID: core.MetachainShardId, Hash: hex.EncodeToString(hash)}},
			},
		}
	}
	_, err := common.NewRecoveryCheckpoint(nil)
	require.ErrorIs(t, err, common.ErrInvalidRecoveryCheckpoint)
	disabled := cfg()
	disabled.HardforkRecoveryCheckpoint.Enabled = false
	checkpoint, err := common.NewRecoveryCheckpoint(disabled)
	require.NoError(t, err)
	require.Nil(t, checkpoint)
	require.False(t, checkpoint.IsDiscarded(10, 0, hash))
	require.False(t, checkpoint.HasAllShards(1))
	got, ok := checkpoint.HeaderHash(0)
	require.False(t, ok)
	require.Nil(t, got)
	for _, mutate := range []func(*config.Config){
		func(c *config.Config) { c.HardforkRecoveryCheckpoint.Round = 0 },
		func(c *config.Config) { c.HardforkRecoveryCheckpoint.Round = math.MaxUint64 },
		func(c *config.Config) { c.HardforkRecoveryCheckpoint.Headers[1].ShardID = 0 },
		func(c *config.Config) {
			c.HardforkRecoveryCheckpoint.Headers = c.HardforkRecoveryCheckpoint.Headers[:1]
		},
		func(c *config.Config) { c.HardforkRecoveryCheckpoint.Headers[1].ShardID = 1 },
	} {
		specimen := cfg()
		mutate(specimen)
		actual, e := common.NewRecoveryCheckpoint(specimen)
		require.Nil(t, actual)
		require.ErrorIs(t, e, common.ErrInvalidRecoveryCheckpoint)
	}
	checkpoint, err = common.NewRecoveryCheckpoint(cfg())
	require.NoError(t, err)
	got, ok = checkpoint.HeaderHash(0)
	require.True(t, ok)
	require.Equal(t, hash, got)
	got[0]++
	again, ok := checkpoint.HeaderHash(0)
	require.True(t, ok)
	require.Equal(t, hash, again)
	got, ok = checkpoint.HeaderHash(1)
	require.False(t, ok)
	require.Nil(t, got)
	incomplete := cfg()
	incomplete.HardforkRecoveryCheckpoint.Headers[0].ShardID = 2
	checkpoint, err = common.NewRecoveryCheckpoint(incomplete)
	require.NoError(t, err)
	require.False(t, checkpoint.HasAllShards(1))
}
