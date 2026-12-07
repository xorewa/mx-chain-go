package counters

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Ordinary in-budget counters reflect successful native parsing of fungible
// and multi-token metadata. This does not execute or authorize any transfer.
func TestQualF4SP218OrdinaryNativeCounterReadback(t *testing.T) {
	parser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	c, err := NewUsageCounter(parser, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.FixCorrectSmallIntAndGasLimitsFlag))
	require.NoError(t, err)
	c.SetMaximumValues(map[string]uint64{maxBuiltinCalls: 10, maxTransfers: 10, maxTrieReads: 10})
	sender, receiver := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32)
	ft, nft := []byte("SAMPLE-abcdef"), []byte("ART-abcdef")
	one := &vmcommon.ContractCallInput{
		RecipientAddr: receiver, Function: core.BuiltInFunctionESDTTransfer,
		VMInput: vmcommon.VMInput{CallerAddr: sender, Arguments: [][]byte{ft, {7}}},
	}
	batch := &vmcommon.ContractCallInput{
		RecipientAddr: sender, Function: core.BuiltInFunctionMultiESDTNFTTransfer,
		VMInput: vmcommon.VMInput{CallerAddr: sender, Arguments: [][]byte{receiver, {2}, ft, {0}, {3}, nft, {1}, {1}}},
	}
	require.NoError(t, c.ProcessMaxBuiltInCounters(one))
	first := c.GetCounterValues()
	require.Equal(t, map[string]uint64{crtBuiltinCalls: 1, crtTransfers: 1, crtTrieReads: 0}, first)
	require.NoError(t, c.ProcessMaxBuiltInCounters(batch))
	require.NoError(t, c.ProcessCrtNumberOfTrieReadsCounter())
	require.NoError(t, c.ProcessCrtNumberOfTrieReadsCounter())
	second := c.GetCounterValues()
	require.Equal(t, map[string]uint64{crtBuiltinCalls: 2, crtTransfers: 3, crtTrieReads: 2}, second)
	require.Equal(t, map[string]uint64{crtBuiltinCalls: 1, crtTransfers: 1, crtTrieReads: 0}, first)
	c.ResetCounters()
	require.Equal(t, map[string]uint64{crtBuiltinCalls: 0, crtTransfers: 0, crtTrieReads: 0}, c.GetCounterValues())
	require.Equal(t, map[string]uint64{crtBuiltinCalls: 2, crtTransfers: 3, crtTrieReads: 2}, second)
}
