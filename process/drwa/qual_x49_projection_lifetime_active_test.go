package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualX49ProjectionLifetimeAtExactActiveHeader(t *testing.T) {
	// SYNTHETIC test profile only. No production lifetime is selected here.
	w := sp228WorldNew(t, 4, 2, 2)
	f, source := qualR50NativeProfileParams(t, w,
		[]byte(`{"params":{"max_shard_action_projection_lifetime":17}}`))
	current, err := f.NativeActiveProfileParamsAt(w.ctx)
	require.NoError(t, err)
	value, err := current.MaxShardActionProjectionLifetime()
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(17), value)
	require.Same(t, w.ctx, source.observed)

	foreign, err := f.NativeActiveProfileParamsAt(&HeaderTimeContext{})
	require.NoError(t, err)
	_, err = foreign.MaxShardActionProjectionLifetime()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	owner := &qualR50ActiveProfilePin{pin: [32]byte{1}}
	input := qualR50ProfileInput(t, []byte(`{"params":{"max_shard_action_projection_lifetime":17}}`))
	stale, err := NewActiveProfileParams(input.Minimum, input.ProfileParams, owner)
	require.NoError(t, err)
	_, err = stale.MaxShardActionProjectionLifetime()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = (*ActiveProfileParams)(nil).MaxShardActionProjectionLifetime()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	absentInput := qualR50ProfileInput(t, []byte(`{"params":{}}`))
	owner.pin = absentInput.Minimum.ProfileDigest
	absent, err := NewActiveProfileParams(absentInput.Minimum, absentInput.ProfileParams, owner)
	require.NoError(t, err)
	_, err = absent.MaxShardActionProjectionLifetime()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
}
