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

// This input is copied byte-for-byte to the upstream 5123176d1fa9 probe.
// It has the priced driver's full argument shape, but names an ordinary token.
func y20OrdinaryPhaseAckCall(t *testing.T, contextArgs VMContextArgs) []byte {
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
		GasProvided: 1000, CallType: vmData.DirectCall,
		Arguments: [][]byte{[]byte("CEB"), []byte("CLOSURE_ACK"), []byte("ORD-abcdef"),
			{0, 0, 0, 0}, []byte("header"), []byte("evidence")},
	}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "DRWAAcknowledgePhase"}
	context.SetGasProvided(input.GasProvided)
	code := contract.Execute(input)
	output := context.CreateVMOutput()
	output.ReturnCode = code
	encoded, err := json.Marshal(output)
	require.NoError(t, err)
	return encoded
}

func TestY20OrdinaryPhaseAckCapture(t *testing.T) {
	got := y20OrdinaryPhaseAckCall(t, createDefaultEeiArgs())
	t.Logf("Y20_ORDINARY_PHASE_ACK=%s", got)
}
