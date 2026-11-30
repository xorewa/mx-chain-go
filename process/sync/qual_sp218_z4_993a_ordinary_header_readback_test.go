package sync

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Observe the already-present chain header metadata with no synchronization,
// requests, storage mutation, consensus or node operation.
func TestQualSP218Z4Pin993aOrdinaryHeaderReadback(t *testing.T) {
	genesis := &block.MetaBlock{Nonce: 0, Round: 20}
	current := &block.MetaBlock{Nonce: 3, Round: 47}
	var displayed data.HeaderHandler
	base := &baseBootstrap{chainHandler: &testscommon.ChainHandlerStub{
		GetGenesisHeaderCalled:      func() data.HeaderHandler { return genesis },
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return displayed },
	}}
	meta := &MetaBootstrap{baseBootstrap: base}
	require.Same(t, genesis, base.getCurrentBlock())
	require.Equal(t, uint64(0), meta.currentBlockNonce())

	displayed = current
	require.Same(t, current, base.getCurrentBlock())
	require.Equal(t, uint64(3), meta.currentBlockNonce())
}
