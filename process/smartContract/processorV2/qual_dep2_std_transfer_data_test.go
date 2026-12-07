package processorV2

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardMultiTokenCallbackData(t *testing.T) {
	sender, recipient := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	coord := &mock.CoordinatorStub{SelfIdCalled: func() uint32 { return 2 }, ComputeIdCalled: func(addr []byte) uint32 { return uint32(addr[31]) }}
	parser, err := parsers.NewESDTTransferParser(&marshallerMock.MarshalizerMock{})
	require.NoError(t, err)
	sc := &scProcessor{shardCoordinator: coord, argsParser: smartContract.NewArgumentParser(), esdtTransferParser: parser}
	parts := []string{core.BuiltInFunctionMultiESDTNFTTransfer, "02", hex.EncodeToString([]byte("COIN-abcdef")), "00", "05", hex.EncodeToString([]byte("ART-abcdef")), "01", "01"}
	want := strings.Join(parts, "@")
	withCall := want + "@" + hex.EncodeToString([]byte("ordinaryCallback")) + "@0a"
	result, ok := sc.isCrossShardESDTTransfer(sender, recipient, []byte(withCall))
	require.True(t, ok)
	require.Equal(t, want, result)
	for _, raw := range []string{"ESDTTransfer@nothex@01", "unknownFunction@01@02"} {
		got, ok := sc.isCrossShardESDTTransfer(sender, recipient, []byte(raw))
		require.False(t, ok)
		require.Empty(t, got)
	}
}
