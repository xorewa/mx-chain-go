package config

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualX49ProjectionLifetimeProfileDecoder(t *testing.T) {
	const synthetic = `{"params":{"min_timelock":{"TEST":5},"max_governed_action_lifetime":{"TEST":20},"max_shard_action_projection_lifetime":17}}`
	raw := []byte(synthetic)
	p, err := DecodeDRWAProfileParams(raw, sha256.Sum256(raw))
	require.NoError(t, err)
	value, ok := p.MaxShardActionProjectionLifetimeMS()
	require.True(t, ok)
	require.Equal(t, uint64(17), value)
	minimum, ok := p.MinTimelockMS("TEST")
	require.True(t, ok)
	require.Equal(t, uint64(5), minimum)
	maximum, ok := p.MaxLifetimeMS("TEST")
	require.True(t, ok)
	require.Equal(t, uint64(20), maximum)
	_, err = DecodeDRWAProfileParams(raw, [32]byte{1})
	require.ErrorIs(t, err, ErrDRWAProfileParams)

	missing := []byte(`{"params":{"min_timelock":{"TEST":5}}}`)
	without, err := DecodeDRWAProfileParams(missing, sha256.Sum256(missing))
	require.NoError(t, err)
	_, ok = without.MaxShardActionProjectionLifetimeMS()
	require.False(t, ok)
	_, ok = (*DRWAProfileParams)(nil).MaxShardActionProjectionLifetimeMS()
	require.False(t, ok)
	for name, input := range map[string]string{
		"zero":      `{"params":{"max_shard_action_projection_lifetime":0}}`,
		"negative":  `{"params":{"max_shard_action_projection_lifetime":-1}}`,
		"string":    `{"params":{"max_shard_action_projection_lifetime":"17"}}`,
		"fraction":  `{"params":{"max_shard_action_projection_lifetime":17.5}}`,
		"null":      `{"params":{"max_shard_action_projection_lifetime":null}}`,
		"duplicate": `{"params":{"max_shard_action_projection_lifetime":17,"max_shard_action_projection_lifetime":18}}`,
		"alias":     `{"params":{"MAX_SHARD_ACTION_PROJECTION_LIFETIME":17}}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := []byte(input)
			_, err := DecodeDRWAProfileParams(body, sha256.Sum256(body))
			require.ErrorIs(t, err, ErrDRWAProfileParams)
		})
	}
}
