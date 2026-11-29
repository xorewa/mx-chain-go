package facade

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/facade/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type ordinaryDisplayEncoder struct{ *mock.NodeStub }

func (o *ordinaryDisplayEncoder) EncodeAddressPubkey(label []byte) (string, error) {
	if string(label) == "good" {
		return "display-good", nil
	}
	return "", errors.New("display encoding unavailable")
}

// Only a local projection of synthetic display records. Converter errors
// retain the surrounding data and the documented empty/default labels.
func TestQualSP218Z2OrdinaryOutputDisplayFallback(t *testing.T) {
	nf := &nodeFacade{node: &ordinaryDisplayEncoder{&mock.NodeStub{}}}
	in := &vmcommon.VMOutput{
		ReturnCode: vmcommon.Ok,
		ReturnData: [][]byte{[]byte("note")},
		OutputAccounts: map[string]*vmcommon.OutputAccount{
			"one": {Address: []byte("bad1"), Balance: big.NewInt(3)},
			"two": {Address: []byte("good"), OutputTransfers: []vmcommon.OutputTransfer{
				{SenderAddress: []byte("bad2"), Value: big.NewInt(4)},
			}},
		},
		Logs: []*vmcommon.LogEntry{{Address: []byte("bad3"), Identifier: []byte("note"),
			Data: [][]byte{[]byte("caption")}}},
	}
	out := nf.convertVmOutputToApiResponse(in)
	require.Equal(t, "ok", out.ReturnCode)
	require.Equal(t, [][]byte{[]byte("note")}, out.ReturnData)
	require.Equal(t, "", out.OutputAccounts["6f6e65"].Address)
	require.Equal(t, big.NewInt(3), out.OutputAccounts["6f6e65"].Balance)
	require.Equal(t, "display-good", out.OutputAccounts["74776f"].Address)
	require.Equal(t, []vm.OutputTransferApi{{SenderAddress: "display-good", Value: big.NewInt(4)}},
		out.OutputAccounts["74776f"].OutputTransfers)
	require.Equal(t, []*vm.LogEntryApi{{Identifier: []byte("note"), Address: "",
		Data: []byte("caption"), AdditionalData: [][]byte{[]byte("caption")}}}, out.Logs)
}
