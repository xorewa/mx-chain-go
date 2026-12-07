package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// The selected-history collector must also safely refuse a nil native result
// when handed a concrete in-memory native header. The canonical persisted
// header decoder cannot preserve a typed nil result; complete persisted
// history refusal is covered separately by TestNativeAcceptedHistorySelectedPath.
// No custom HeaderHandler, fabricated result authority or production seam.
func TestQualR22CarriedResultCollectorRefusesNilNativeResult(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shard  uint32
		header data.HeaderHandler
	}{
		{"shard", 0, &block.HeaderV3{ShardID: 0, Nonce: 2, ExecutionResults: []*block.ExecutionResult{nil}}},
		{"meta", core.MetachainShardId, &block.MetaBlockV3{Nonce: 2, ExecutionResults: []*block.MetaExecutionResult{nil}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carried := make(map[string]data.BaseExecutionResultHandler)
			require.ErrorIs(t, selectedHistoryCarriedResults(&nativeAcceptedHistory{shard: tc.shard}, tc.header, carried, 32), drwa.ErrFinalityImport)
			require.Empty(t, carried)
		})
	}
}
