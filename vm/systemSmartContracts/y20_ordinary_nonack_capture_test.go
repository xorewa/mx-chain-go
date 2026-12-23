package systemSmartContracts

import (
	"bytes"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This test source is also run unchanged on upstream 5123176d1fa9.
func y20OrdinaryNonACKCall(t *testing.T, contextArgs VMContextArgs) []byte {
	t.Helper()
	context, err := NewVMContext(contextArgs)
	require.NoError(t, err)
	context.SetSCAddress(core.ESDTSCAddress)
	args := createMockArgumentsForESDT()
	args.Eei = context
	args.ESDTSCAddress = bytes.Clone(core.ESDTSCAddress)
	contract, err := NewESDTSmartContract(args)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: bytes.Clone(core.SystemAccountAddress), CallValue: big.NewInt(0),
		GasProvided: 1000, CallType: vmData.DirectCall, Arguments: [][]byte{[]byte("ORD-abcdef")},
	}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "DRWAReplicateBootstrapState"}
	context.SetGasProvided(input.GasProvided)
	code := contract.Execute(input)
	output := context.CreateVMOutput()
	output.ReturnCode = code
	encoded, err := json.Marshal(output)
	require.NoError(t, err)
	return encoded
}

func TestY20OrdinaryNonACKCapture(t *testing.T) {
	t.Logf("Y20_ORDINARY_NONACK=%s", y20OrdinaryNonACKCall(t, createDefaultEeiArgs()))
}
