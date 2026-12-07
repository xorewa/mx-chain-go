package coordinator

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/preprocMocks"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryBlockRequestResetNotifiesAvailablePreprocessors(t *testing.T) {
	t.Parallel()
	args := createMockArgs()
	calls := []block.Type{}
	args.PreProcessors = &preprocMocks.PreProcessorContainerMock{
		KeysCalled: func() []block.Type { return []block.Type{block.TxBlock, block.PeerBlock, block.RewardsBlock} },
		GetCalled: func(typ block.Type) (process.PreProcessor, error) {
			if typ == block.PeerBlock {
				return nil, errors.New("component unavailable")
			}
			return &preprocMocks.PreProcessorMock{CreateBlockStartedCalled: func() { calls = append(calls, typ) }}, nil
		},
	}
	requester, err := NewBlockDataRequester(args)
	require.NoError(t, err)
	requester.requestedTxs[block.TxBlock] = 3
	requester.Reset()
	require.Empty(t, requester.requestedTxs)
	require.Equal(t, []block.Type{block.TxBlock, block.RewardsBlock}, calls)
}
