package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestX58R53OP02ColdRetentionCapUsesPinnedNativeLimits(t *testing.T) {
	limits := config.DRWAInitialProgrammeLimits{Files: 1, FileBytes: 64, AggregateBytes: 4096,
		RecordBytes: 512, FieldBytes: 32, RoleBytes: 16, Members: 5,
		Records: 1, RetainedBytes: 700, NewRecordsPerEpoch: 1,
		AdmissionRole: []byte{1}, IndependentRole: []byte{2}}
	require.NoError(t, limits.Validate())
	require.Equal(t, 700, op02ColdRetentionCap(limits, 4096, 512))
	require.Zero(t, op02ColdRetentionCap(limits, 8192, 512), "an enlarged aggregate refuses")
	require.Zero(t, op02ColdRetentionCap(limits, 4096, 256), "a changed record ceiling refuses")
	limits.RetainedBytes = 0
	require.Zero(t, op02ColdRetentionCap(limits, 4096, 512), "an invalid selected limit refuses")
}
