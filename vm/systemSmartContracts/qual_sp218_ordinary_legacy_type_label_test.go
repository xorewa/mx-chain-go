package systemSmartContracts

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// A historical ordinary metadata profile predating the dynamic-family label
// uses the original NFT type name. Only the detached label conversion is
// exercised; no contract entry point, registry, or state is constructed.
func TestQualSP218OrdinaryHistoricalNFTTypeLabel(t *testing.T) {
	metadata := &esdt{enableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()}
	withDecimals, label, err := metadata.getTokenType([]byte("NFT"))
	require.NoError(t, err)
	require.False(t, withDecimals)
	require.Equal(t, []byte(core.NonFungibleESDT), label)
}
