package process

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

func TestX51ReplayPlanWalksCommittedHashesAndStopsAtExecution(t *testing.T) {
	previous := &block.HeaderV3{Nonce: 11, Epoch: 4, PrevHash: []byte("hash-10")}
	current := &block.HeaderV3{Nonce: 12, Epoch: 5, PrevHash: []byte("hash-11")}
	lookups := 0
	getPrevious := func(header data.HeaderHandler) (data.HeaderHandler, error) {
		lookups++
		require.Same(t, current, header)
		return previous, nil
	}
	plan, err := CollectReplayHeaders(current, []byte("hash-12"), 10, []byte("hash-10"), getPrevious)
	require.NoError(t, err)
	require.Equal(t, 1, lookups)
	require.Len(t, plan, 2)
	require.Same(t, current, plan[0].Header)
	require.Equal(t, []byte("hash-12"), plan[0].Hash)
	require.Same(t, previous, plan[1].Header)
	require.Equal(t, []byte("hash-11"), plan[1].Hash)

	plan, err = CollectReplayHeaders(current, nil, 12, []byte("hash-12"), func(data.HeaderHandler) (data.HeaderHandler, error) {
		t.Fatal("already executed header must not be walked")
		return nil, nil
	})
	require.NoError(t, err)
	require.Empty(t, plan)
}

func TestX51ReplayValidatorEpochUsesFirstPendingCommittedHeader(t *testing.T) {
	current := &block.HeaderV3{Nonce: 12, Epoch: 5, PrevHash: []byte("hash-11"),
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderNonce: 10, HeaderHash: []byte("hash-10"),
		}},
	}
	previous := &block.HeaderV3{Nonce: 11, Epoch: 4, PrevHash: []byte("hash-10")}
	calls := 0
	validatorEpoch, err := FirstReplayValidatorEpoch(current, func(header data.HeaderHandler) (data.HeaderHandler, error) {
		calls++
		require.Same(t, current, header)
		return previous, nil
	})
	require.NoError(t, err)
	require.EqualValues(t, 3, validatorEpoch)
	require.Equal(t, 1, calls)

	validatorEpoch, err = FirstReplayValidatorEpoch(&block.Header{Epoch: 5}, func(data.HeaderHandler) (data.HeaderHandler, error) {
		t.Fatal("ordinary header requires no V3 replay walk")
		return nil, nil
	})
	require.NoError(t, err)
	require.EqualValues(t, 4, validatorEpoch)
}

func TestX51ReplayValidatorEpochRefusesMissingCommittedPredecessor(t *testing.T) {
	anchor := &block.HeaderV3{Nonce: 12, Epoch: 5, PrevHash: []byte("hash-11"),
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
			HeaderNonce: 10, HeaderHash: []byte("hash-10"),
		}},
	}
	lookups := 0
	validatorEpoch, err := FirstReplayValidatorEpoch(anchor, func(header data.HeaderHandler) (data.HeaderHandler, error) {
		lookups++
		require.Same(t, anchor, header)
		return nil, ErrMissingHeader
	})
	require.ErrorIs(t, err, ErrMissingHeader)
	require.Zero(t, validatorEpoch)
	require.Equal(t, 1, lookups)
}
