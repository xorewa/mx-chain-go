package sync

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Pure local metadata readback; no synchronization, fork handling, network,
// transaction processing, missing-data request or consensus operation.
func TestQualSP218Z4Broad3OrdinaryLocalHeaderReadback(t *testing.T) {
	genesis := &block.Header{Nonce: 2, Epoch: 1, Round: 3}
	current := &block.Header{Nonce: 24, Epoch: 4, Round: 30}
	var displayed data.HeaderHandler
	local := &baseBootstrap{chainHandler: &testscommon.ChainHandlerStub{
		GetGenesisHeaderCalled:      func() data.HeaderHandler { return genesis },
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return displayed },
	}}
	require.Equal(t, genesis.Nonce, local.getNonceForCurrentBlock())
	epoch, round := local.getEpochAndRoundOfCurrentBlock()
	require.Equal(t, genesis.Epoch, epoch)
	require.Equal(t, genesis.Round, round)
	displayed = current
	require.Equal(t, current.Nonce, local.getNonceForCurrentBlock())
	epoch, round = local.getEpochAndRoundOfCurrentBlock()
	require.Equal(t, current.Epoch, epoch)
	require.Equal(t, current.Round, round)
}

func TestQualSP218Z4Broad3OrdinaryMiniBlockMetadataReadback(t *testing.T) {
	first, second := []byte("first ordinary miniblock"), []byte("second ordinary miniblock")
	header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: first}, {Hash: second}}}
	one := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("ordinary record one")}}
	two := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("ordinary record two")}}
	local := &baseBootstrap{miniBlocksProvider: &mock.MiniBlocksProviderStub{
		GetMiniBlocksCalled: func(hashes [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
			require.Equal(t, [][]byte{first, second}, hashes)
			return []*block.MiniblockAndHash{{Hash: first, Miniblock: one}, {Hash: second, Miniblock: two}}, nil
		},
	}}
	result, err := local.getHeaderMiniBlocks(header)
	require.NoError(t, err)
	require.Equal(t, block.MiniBlockSlice{one, two}, result)
}
