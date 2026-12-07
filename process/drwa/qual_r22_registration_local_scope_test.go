package drwa

import (
	"context"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// A local source must refuse an unsupported shard or cancelled observation
// before acquiring any private role or reading a native record. The caller
// receives no coordinate, value or proof.
func TestQualR22RegistrationLocalSourceScopeRefusal(t *testing.T) {
	local, err := newRegistrationLocalSource(t.TempDir())
	require.NoError(t, err)
	ctx := context.Background()
	key := []byte("unit-local-read")

	actual, err := local.readCurrent(ctx, core.MetachainShardId, key, 4096)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, actual)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	actual, err = local.readCurrent(cancelled, 0, key, 4096)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, actual)
}
