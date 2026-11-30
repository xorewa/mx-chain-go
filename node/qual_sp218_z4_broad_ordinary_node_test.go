package node

import (
	"bytes"
	"errors"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/block"
	factoryMocks "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestQualSP218Z4BroadOrdinaryAddressDiagnostic(t *testing.T) {
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	addr, err := converter.Encode(bytes.Repeat([]byte{0x36}, 32))
	require.NoError(t, err)
	n := &Node{coreComponents: &factoryMocks.CoreComponentsHolderStub{AddressPubKeyConverterCalled: func() core.PubkeyConverter { return converter }}}
	require.Empty(t, n.extractAddressFromError(errors.New("ordinary diagnostic without an address")))
	require.Equal(t, addr, n.extractAddressFromError(errors.New("ordinary diagnostic for address "+addr+" unavailable")))
}

func TestQualSP218Z4BroadOrdinaryExecutedRootReadback(t *testing.T) {
	n := &Node{}
	root := []byte("ordinary executed root")
	legacy := &block.Header{RootHash: root}
	require.Equal(t, root, n.getLastExecutionRootHashOnHeader(legacy))
	current := &block.HeaderV3{LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{RootHash: root}}}
	require.Equal(t, root, n.getLastExecutionRootHashOnHeader(current))
}
