package process

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestQualX31NativeReplayPlanRejectsBrokenChain(t *testing.T) {
	predecessorHash := []byte("predecessor")
	executedHash := []byte("executed")
	anchor := &block.HeaderV3{Nonce: 11, Epoch: 4, PrevHash: predecessorHash}
	for _, tc := range []struct {
		name      string
		previous  *block.HeaderV3
		lookupErr error
		wantErr   error
	}{
		{"missing predecessor", nil, ErrMissingHeader, ErrMissingHeader},
		{"wrong nonce at predecessor hash", &block.HeaderV3{Nonce: 9}, nil, ErrWrongNonceInBlock},
		{"first replay does not link to carried result", &block.HeaderV3{Nonce: 10, PrevHash: []byte("other")}, nil, ErrBlockHashDoesNotMatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames, err := CollectReplayHeaders(anchor, nil, 9, executedHash, func(header data.HeaderHandler) (data.HeaderHandler, error) {
				require.Equal(t, predecessorHash, header.GetPrevHash())
				return tc.previous, tc.lookupErr
			})
			require.ErrorIs(t, err, tc.wantErr)
			require.Empty(t, frames)
		})
	}
}

func TestQualX31ReplayValidatorEpochWithNoEarlierBlock(t *testing.T) {
	getPrevious := func(data.HeaderHandler) (data.HeaderHandler, error) {
		return nil, errors.New("unexpected lookup outside the replay range")
	}
	oldest, err := FirstReplayValidatorEpoch(&block.HeaderV3{Epoch: 2, Nonce: 10}, getPrevious)
	require.ErrorIs(t, err, common.ErrNilLastExecutionResultHandler)
	require.Zero(t, oldest)

	anchor := &block.HeaderV3{Epoch: 2, Nonce: 10, LastExecutionResult: &block.ExecutionResultInfo{
		ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 10},
	}}
	oldest, err = FirstReplayValidatorEpoch(anchor, getPrevious)
	require.NoError(t, err)
	require.EqualValues(t, 1, oldest)
	oldest, err = FirstReplayValidatorEpoch(&block.Header{Epoch: 0}, getPrevious)
	require.NoError(t, err)
	require.Zero(t, oldest)
}
