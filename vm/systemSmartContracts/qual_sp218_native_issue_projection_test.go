package systemSmartContracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218NativeIssueProjection(t *testing.T) {
	args := createMockArgumentsForESDT()
	flags := args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	flags.AddActiveFlags(common.DynamicESDTFlag)
	vmArgs := createDefaultEeiArgs()
	vmArgs.EnableEpochsHandler = flags
	host, err := NewVMContext(vmArgs)
	require.NoError(t, err)
	host.SetSCAddress(core.ESDTSCAddress)
	args.Eei = host
	e, err := NewESDTSmartContract(args)
	require.NoError(t, err)

	issuer := bytes.Repeat([]byte{0x37}, 32)
	input := &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{
			CallerAddr: issuer, CallValue: big.NewInt(1000), GasProvided: 100000,
			Arguments: [][]byte{[]byte("OrdinaryTest"), []byte("ORD"), {100}, {10}},
		},
		RecipientAddr: core.ESDTSCAddress, Function: "issue",
	}
	host.gasRemaining = input.GasProvided
	require.Equal(t, vmcommon.Ok, e.Execute(input))
	out := host.CreateVMOutput()
	var record *ESDTDataV2
	for k, v := range host.storageUpdate[string(core.ESDTSCAddress)] {
		if !strings.HasPrefix(k, "ORD-") {
			continue
		}
		require.Nil(t, record)
		record = &ESDTDataV2{}
		require.NoError(t, args.Marshalizer.Unmarshal(record, v))
	}
	require.NotNil(t, record)
	require.Equal(t, issuer, record.OwnerAddress)
	require.Equal(t, []byte(core.FungibleESDT), record.TokenType)
	require.Equal(t, []byte("OrdinaryTest"), record.TokenName)
	require.Equal(t, []byte("ORD"), record.TickerName)
	require.Zero(t, big.NewInt(100).Cmp(record.MintedValue))
	require.Equal(t, uint32(10), record.NumDecimals)
	require.Equal(t, input.GasProvided-args.GasCost.MetaChainSystemSCsCost.ESDTIssue, out.GasRemaining)
	projection, err := json.Marshal(struct {
		Record *ESDTDataV2
		Output *vmcommon.VMOutput
	}{record, out})
	require.NoError(t, err)
	t.Logf("ordinary native issuance complete in-memory state/output projection SHA256 %x", sha256.Sum256(projection))
}
