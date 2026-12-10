package headertime_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	nodeErrors "github.com/multiversx/mx-chain-go/errors"
	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/stretchr/testify/require"
)

func TestQualF1NativeHeaderMillisecondsReadOnly(t *testing.T) {
	flags, _, _ := dependencies(t)
	p := clock(t)
	active := begin(t, p)
	for _, h := range []data.HeaderHandler{
		&block.HeaderV3{Epoch: 10, ShardID: 1, TimestampMs: 1234567},
		&block.MetaBlockV3{Epoch: 10, TimestampMs: 1234567},
	} {
		before := h.ShallowClone()
		unchanged := func() {
			t.Helper()
			require.Equal(t, before, h)
			current, err := p.EvaluatedHeaderTimeContext()
			require.NoError(t, err)
			require.Same(t, active, current)
			ms, err := active.Milliseconds()
			require.NoError(t, err)
			require.Equal(t, ht.HeaderMilliseconds(1234567), ms)
		}
		ms, err := ht.NativeHeaderMilliseconds(h, flags)
		require.NoError(t, err)
		require.Equal(t, ht.HeaderMilliseconds(1234567), ms)
		unchanged()

		ms, err = ht.NativeHeaderMilliseconds(nil, flags)
		require.ErrorIs(t, err, common.ErrNilHeaderHandler)
		require.Zero(t, ms)
		unchanged()

		ms, err = ht.NativeHeaderMilliseconds(h, nil)
		require.ErrorIs(t, err, nodeErrors.ErrNilEnableEpochsHandler)
		require.Zero(t, ms)
		unchanged()

		require.NoError(t, h.SetEpoch(9))
		changed := h.ShallowClone()
		ms, err = ht.NativeHeaderMilliseconds(h, flags)
		require.ErrorIs(t, err, ht.ErrUnavailableHeaderTime)
		require.Zero(t, ms)
		require.Equal(t, changed, h)
		require.NoError(t, h.SetEpoch(10))
		unchanged()

		require.NoError(t, h.SetTimeStamp(0))
		changed = h.ShallowClone()
		ms, err = ht.NativeHeaderMilliseconds(h, flags)
		require.ErrorIs(t, err, ht.ErrUnavailableHeaderTime)
		require.Zero(t, ms)
		require.Equal(t, changed, h)
		require.NoError(t, h.SetTimeStamp(1234567))
		unchanged()

		ms, err = ht.NativeHeaderMilliseconds(h, flags)
		require.NoError(t, err)
		require.Equal(t, ht.HeaderMilliseconds(1234567), ms)
		unchanged()
	}
}
