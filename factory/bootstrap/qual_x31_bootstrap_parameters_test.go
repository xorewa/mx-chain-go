package bootstrap

import (
	"testing"

	"github.com/multiversx/mx-chain-go/epochStart/bootstrap"
	"github.com/stretchr/testify/require"
)

func TestQualX31BootstrapReportsKnownValidatorHistoryFloor(t *testing.T) {
	params := &bootstrapParams{}
	epoch, known := params.DRWAReplayValidatorEpoch()
	require.False(t, known)
	require.Zero(t, epoch)

	oldest := uint32(0)
	params.bootstrapParams = bootstrap.Parameters{Epoch: 9, DRWAOldestEpoch: &oldest}
	epoch, known = params.DRWAReplayValidatorEpoch()
	require.True(t, known)
	require.Zero(t, epoch)
}
