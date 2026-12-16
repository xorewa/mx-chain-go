package block

import (
	"bytes"
	"testing"

	coreblock "github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// A V3 settled header has to carry its own base execution result before the
// final tuple can be published. The refusal cannot fall back to the header's
// candidate root or change final-block state.
func TestX58R52SettledV3RequiresBaseExecutionResult(t *testing.T) {
	called := false
	processor := &metaProcessor{baseProcessor: &baseProcessor{blockChain: &testscommon.ChainHandlerStub{
		SetFinalBlockInfoCalled: func(uint64, []byte, []byte) { called = true },
	}}}
	hash := []byte("TEST-ONLY settled meta hash")
	require.False(t, processor.setSettledBlockInfo(hash, &coreblock.MetaBlockV3{}, hash))
	require.False(t, called)

	base := &coreblock.BaseExecutionResult{HeaderNonce: 9, HeaderHash: []byte("executed header"), RootHash: []byte("executed root")}
	header := &coreblock.MetaBlockV3{LastExecutionResult: &coreblock.MetaExecutionResultInfo{
		ExecutionResult: &coreblock.BaseMetaExecutionResult{BaseExecutionResult: base},
	}}
	processor.blockChain = &testscommon.ChainHandlerStub{SetFinalBlockInfoCalled: func(nonce uint64, gotHash, root []byte) {
		called = true
		require.EqualValues(t, 9, nonce)
		require.True(t, bytes.Equal(base.HeaderHash, gotHash))
		require.True(t, bytes.Equal(base.RootHash, root))
	}}
	require.True(t, processor.setSettledBlockInfo(hash, header, hash))
	require.True(t, called)
}
