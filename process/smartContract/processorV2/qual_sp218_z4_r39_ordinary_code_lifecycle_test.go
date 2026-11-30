package processorV2

import (
	"bytes"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
	"testing"
)

// The code byte slices represent inert ordinary metadata, not execution.
func TestQualSP218Z4R39OrdinaryCodeLifecycle(t *testing.T) {
	address := make([]byte, 32)
	address[8], address[31] = 5, 42
	require.True(t, core.IsSmartContractAddress(address))
	owner := bytes.Repeat([]byte{0x23}, 32)
	initialCode := []byte("ordinary version one")
	upgradedCode := []byte("ordinary version two")
	initialMetadata := (&vmcommon.CodeMetadata{Upgradeable: true}).ToBytes()
	upgradedMetadata := (&vmcommon.CodeMetadata{Upgradeable: true, Readable: true}).ToBytes()
	account := createAccount(address)
	require.NotNil(t, account)
	var storedCode []byte
	sc := &scProcessor{
		accounts:       &stateMock.AccountsStub{GetCodeCalled: func([]byte) []byte { return storedCode }},
		blockChainHook: &testscommon.BlockChainHookStub{FilterCodeMetadataForUpgradeCalled: func(input []byte) ([]byte, error) { return bytes.Clone(input), nil }},
		pubkeyConv:     &testscommon.PubkeyConverterStub{},
	}
	apply := (&VMOutputAccountsProcessor{sc: sc}).updateSmartContractCodeStep
	output := &vmcommon.VMOutput{}
	deployment := &vmcommon.OutputAccount{Address: address, Code: initialCode, CodeMetadata: initialMetadata, CodeDeployerAddress: owner}
	entry, err := apply(output, account, deployment)
	require.NoError(t, err)
	require.NotNil(t, entry)
	require.Equal(t, []byte(core.SCDeployIdentifier), entry.Identifier)
	require.Equal(t, address, entry.Address)
	require.Equal(t, [][]byte{address, owner}, entry.Topics)
	require.Equal(t, owner, account.GetOwnerAddress())
	require.Equal(t, initialMetadata, account.GetCodeMetadata())
	require.Equal(t, initialCode, account.(interface{ GetCode() []byte }).GetCode())
	require.Equal(t, []*vmcommon.LogEntry{entry}, output.Logs)
	// Simulate the already persisted code being returned by the state adapter.
	storedCode = initialCode
	unchangedEntry, err := apply(output, account, deployment)
	require.NoError(t, err)
	require.Nil(t, unchangedEntry)
	require.Len(t, output.Logs, 1)
	upgradeOutput := &vmcommon.VMOutput{}
	upgrade := &vmcommon.OutputAccount{Address: address, Code: upgradedCode, CodeMetadata: upgradedMetadata, CodeDeployerAddress: owner}
	upgradeEntry, err := apply(upgradeOutput, account, upgrade)
	require.NoError(t, err)
	require.NotNil(t, upgradeEntry)
	require.Equal(t, []byte(core.SCUpgradeIdentifier), upgradeEntry.Identifier)
	require.Equal(t, address, upgradeEntry.Address)
	require.Equal(t, [][]byte{address, owner}, upgradeEntry.Topics)
	require.Equal(t, owner, account.GetOwnerAddress())
	require.Equal(t, upgradedMetadata, account.GetCodeMetadata())
	require.Equal(t, upgradedCode, account.(interface{ GetCode() []byte }).GetCode())
	require.Equal(t, []*vmcommon.LogEntry{upgradeEntry}, upgradeOutput.Logs)
}
