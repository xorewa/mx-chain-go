package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestR17InitialShardHistoryCanonicalHold(t *testing.T) {
	metaReads := 0
	source := &drwaFinalityEvidence{
		retention: &drwaFinalityEvidenceRetention{},
		history:   &nativeAcceptedHistory{shard: 1},
		initialMetaHistoryData: func(drwa.NativeInitialPlaneBinding) error {
			metaReads++
			t.Fatal("metachain-only data callback must not serve shard history")
			return drwa.ErrFinalityImport
		},
	}
	require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(drwa.NativeInitialPlaneBinding{Shard: 1}), drwa.ErrInitialShardCanonicalHistoryUnavailable)
	require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(drwa.NativeInitialPlaneBinding{Shard: 1}), drwa.ErrFinalityImport)
	require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(drwa.NativeInitialPlaneBinding{Shard: core.MetachainShardId}), drwa.ErrInitialShardCanonicalHistoryUnavailable)
	source.history.shard = core.MetachainShardId
	require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(drwa.NativeInitialPlaneBinding{Shard: 1}), drwa.ErrInitialShardCanonicalHistoryUnavailable)
	require.Zero(t, metaReads)
}
