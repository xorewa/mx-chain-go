package processorV2

import (
	"encoding/hex"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

// Verify standard valid transfer data serialization for ordinary synthetic
// tokens only. No transaction, contract execution or state mutation is involved.
func TestQualSP218Z4R39OrdinaryTransferData(t *testing.T) {
	source, destination := make([]byte, 32), make([]byte, 32)
	source[0], source[31] = 1, 1
	destination[0], destination[31] = 2, 2
	coordinator := mock.NewMultiShardsCoordinatorMock(3)
	coordinator.CurrentShard = 2
	coordinator.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
	transferParser, err := parsers.NewESDTTransferParser(&marshallerMock.MarshalizerMock{})
	require.NoError(t, err)
	processor := &scProcessor{shardCoordinator: coordinator, argsParser: smartContract.NewArgumentParser(), esdtTransferParser: transferParser}
	ordinaryToken := []byte("ORDINARY-abc123")
	ordinaryNFT := []byte("ART-abc123")
	tests := []struct {
		name, function string
		args           [][]byte
	}{
		{"fungible", core.BuiltInFunctionESDTTransfer, [][]byte{ordinaryToken, {7}}},
		{"nonfungible", core.BuiltInFunctionESDTNFTTransfer, [][]byte{ordinaryNFT, {1}, {1}, destination}},
		{"two tokens", core.BuiltInFunctionMultiESDTNFTTransfer, [][]byte{{2}, ordinaryToken, {0}, {7}, ordinaryNFT, {1}, {1}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parts := []string{tc.function}
			for _, arg := range tc.args {
				parts = append(parts, hex.EncodeToString(arg))
			}
			data := strings.Join(parts, "@")
			returned, ok := processor.isCrossShardESDTTransfer(source, destination, []byte(data))
			require.True(t, ok)
			require.Equal(t, data, returned)
		})
	}
}
