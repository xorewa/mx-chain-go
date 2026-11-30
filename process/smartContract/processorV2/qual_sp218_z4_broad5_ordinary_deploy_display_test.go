package processorV2

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type z4Broad5DisplayConverter struct {
	core.PubkeyConverter
	seen [][]byte
}

func (c *z4Broad5DisplayConverter) SilentEncode(address []byte, log core.Logger) string {
	c.seen = append(c.seen, append([]byte(nil), address...))
	return c.PubkeyConverter.SilentEncode(address, log)
}

// Test detached display of preconstructed ordinary output records.
// No deployment, VM execution, or account mutation.
func TestQualSP218Z4Broad5OrdinaryDeploymentDisplayReadback(t *testing.T) {
	account := bytes.Repeat([]byte{0x41}, 32)
	owner := bytes.Repeat([]byte{0x52}, 32)
	contract := make([]byte, 32)
	contract[31] = 3
	require.False(t, core.IsSmartContractAddress(account))
	require.True(t, core.IsSmartContractAddress(contract))
	converter := &z4Broad5DisplayConverter{PubkeyConverter: testscommon.NewPubkeyConverterMock(32)}
	processor := &scProcessor{pubkeyConv: converter}
	processor.printScDeployed(&vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{
		"account":  {Address: account},
		"contract": {Address: contract},
		"unused":   nil,
	}}, &transaction.Transaction{SndAddr: owner})
	require.Equal(t, [][]byte{contract, owner}, converter.seen)
}
