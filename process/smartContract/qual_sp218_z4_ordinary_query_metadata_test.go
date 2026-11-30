package smartContract

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryQueryBlockMetadata(t *testing.T) {
	h := &block.Header{Nonce: 17}
	calls := 0
	p := &SCQueryService{apiBlockChain: &testscommon.ChainHandlerStub{SetLastExecutedBlockHeaderAndRootHashCalled: func(g data.HeaderHandler, b, r []byte) {
		calls++
		require.Same(t, h, g)
		require.Equal(t, []byte("block"), b)
		require.Equal(t, []byte("root"), r)
	}}}
	require.NoError(t, p.setCurrentBlockInfoV3(h, []byte("root"), []byte("block")))
	require.Equal(t, 1, calls)
}
